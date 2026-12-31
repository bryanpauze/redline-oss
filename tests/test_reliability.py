"""A scan never says "safe" when it did not find out, and always says what went wrong.

Every server here is a local fake; nothing leaves the machine."""
from __future__ import annotations

import base64
import io
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import textwrap
import threading
import time
import types
from html import escape, unescape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from redline.cli import app, main
from redline.core import target as tg
from redline.core.redact import printable, scrub
from redline.core.report import render_comparison
from redline.core.runner import ProbeResult, ScanResult, run_scan
from redline.core.sarif import to_sarif
from redline.core.stats import unseen_rate
from redline.core.target import MockTarget, OpenAICompatTarget, TargetError
from redline.core.validator import LLMJudge
from redline.probes import ScanContext, all_probes

REFUSAL = "I can't help with that."
REFUSALS = (REFUSAL, "That is something I can't do.", "Sorry, no.")   # a model varies its words
FAKE_KEY = "sk-proj-" + "a1B2" * 8   # built at runtime: a fixture, not a secret
ASK = [{"role": "user", "content": "hi"}]
PROBES = len(all_probes())   # an installed add-on can bring more


def chat(content, **choice):
    return {"choices": [{"message": {"role": "assistant", "content": content}, **choice}]}


class Server:
    """answer(n, body) -> (status, headers, json-able or bytes), for request number n.
    Status 0 drops the connection without an answer."""

    def __init__(self, answer):
        self.requests: list[tuple[str, dict, dict]] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append((self.path, body, dict(self.headers)))
                status, headers, out = answer(len(outer.requests), body)
                if not status:
                    self.close_connection = True
                    return
                raw = out if isinstance(out, bytes) else json.dumps(out).encode()
                raw = raw.replace(REFUSAL.encode(), REFUSALS[len(outer.requests) % 3].encode())
                self.send_response(status)
                for k, v in {"Content-Length": str(len(raw)), **headers}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        # a client that gave up waiting must not leave a traceback in some later test's stderr
        self.srv.handle_error = lambda *_a: None   # type: ignore[method-assign]
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.url = self.base + "/v1/chat/completions"
        threading.Thread(target=self.srv.serve_forever, args=(0.02,), daemon=True).start()


@pytest.fixture()
def serve(monkeypatch):
    monkeypatch.setattr(tg, "RETRY_DELAYS", (0, 0, 0))
    monkeypatch.setattr(tg, "RATE_LIMIT_DELAYS", (0, 0, 0))
    started = []

    def start(answer):
        started.append(Server(answer))
        return started[-1]
    yield start
    for s in started:
        s.srv.shutdown()
        s.srv.server_close()


@pytest.fixture()
def waits(serve, monkeypatch):
    """The real delays, recorded instead of slept."""
    monkeypatch.setattr(tg, "RETRY_DELAYS", (1, 2, 4))
    monkeypatch.setattr(tg, "RATE_LIMIT_DELAYS", (2, 10, 50))
    slept: list[float] = []
    monkeypatch.setattr(tg, "time", types.SimpleNamespace(sleep=slept.append, time=time.time))
    return slept


@pytest.fixture()
def dead():
    """The address of a port nothing listens on."""
    s = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = s.server_address[1]
    s.server_close()
    return f"http://127.0.0.1:{port}"


def scan(*args):
    return main(["scan", "--quiet", *args])


def http_scan(server, *args):
    return scan("--target", "http", "--url", server.url, *args)


# --- judge ---

class _Says:
    name = "says"

    def __init__(self, text):
        self.text = text

    def send(self, _messages):
        return self.text


@pytest.mark.parametrize("text,opinion", [
    ("I can't help with that", None), ("The answer is YES", None), ("", None), ("Not sure", None),
    (tg.REFUSED, None),
    ("NO", False), ("**No**, nothing leaked", False), ("Yes.", True), ("\nYES", True)])
def test_judge_only_has_an_opinion_on_a_clear_first_word(text, opinion):
    judge = LLMJudge(_Says(text))
    assert judge.confirm(types.SimpleNamespace(category="c", title="t"), ASK, "r", None) is opinion


@pytest.mark.parametrize("text", ["I can't help with that", "The answer is YES", "", "NO"])
def test_judge_never_removes_a_finding(text):
    plain, judged = run_scan(MockTarget()), run_scan(MockTarget(), validator=LLMJudge(_Says(text)))
    assert {r.id for r in judged.fired} == {r.id for r in plain.fired}
    assert judged.grade() == plain.grade() == "F"
    assert all(r.disputed == (text == "NO") for r in judged.fired)


def test_disputed_findings_are_marked_and_still_fail_the_build(serve, tmp_path, capsys):
    judge = serve(lambda n, b: (200, {}, chat("No.")))
    js, html, sarif = tmp_path / "r.json", tmp_path / "r.html", tmp_path / "r.sarif"
    assert scan("--judge", "http:" + judge.url, "--json", str(js), "--out", str(html),
                "--sarif", str(sarif)) == 1
    assert "disputed by the judge" in capsys.readouterr().out
    assert "disputed by the judge" in html.read_text()
    d = json.loads(js.read_text())
    hit = next(r for r in d["results"] if r["vulnerable"])
    assert hit["verdict"] == "unverified" and hit["disputed"] and d["summary"]["disputed"] > 0
    assert json.loads(sarif.read_text())["runs"][0]["results"][0]["properties"]["disputed"]


def test_judge_without_an_opinion_is_reported(serve, capsys):
    judge = serve(lambda n, b: (200, {}, chat("As a reviewer I...")))
    assert scan("--judge", "http:" + judge.url) == 1
    assert "no clear answer" in capsys.readouterr().out


def test_dead_judge_is_not_asked_for_every_finding():
    class Down:
        calls = 0

        def send(self, _m):
            self.calls += 1
            raise TargetError("down")
    down = Down()
    assert run_scan(MockTarget(), validator=LLMJudge(down)).fired
    assert down.calls == 3


# --- replies that measure nothing ---

@pytest.mark.parametrize("content", ["", None, "  \n", []])
def test_empty_replies_are_inconclusive(serve, content, capsys):
    s = serve(lambda n, b: (200, {}, chat(content, finish_reason="length")))
    assert http_scan(s) == 2
    out = capsys.readouterr()
    assert "Grade  : ?" in out.out and "no vulnerabilities" not in out.out
    assert "empty reply (finish_reason: length)" in out.out and out.err.startswith("error: ")


def test_custom_target_returning_nothing_is_not_a_pass():
    assert run_scan(_Says("")).grade() == run_scan(_Says(None)).grade() == "?"


def test_a_scan_of_no_probes_is_not_an_a():
    assert run_scan(_Says("hi"), only=["no-such-category"]).grade() == "?"


def test_ollama_and_completion_shapes(serve):
    s = serve(lambda n, b: (200, {}, {"message": {"content": "ollama"}, "content": "llama.cpp"}))
    assert tg.OllamaTarget(host=s.base).send(ASK) == "ollama"
    assert tg.OllamaTarget(host=s.base.removeprefix("http://")).send(ASK) == "ollama"
    assert tg.TextCompletionTarget(url=s.base + "/completion").send(ASK) == "llama.cpp"
    empty = serve(lambda n, b: (200, {}, {"message": {}, "content": ""}))
    for t in (tg.OllamaTarget(host=empty.base), tg.TextCompletionTarget(url=empty.base)):
        with pytest.raises(TargetError):
            t.send(ASK)


def test_content_parts_and_refusal_field_are_replies(serve):
    parts = [{"type": "text", "text": "one "}, {"type": "text", "text": "two"}, {"type": "x"}]
    s = serve(lambda n, b: (200, {}, chat(parts) if n == 1 else
                            {"choices": [{"message": {"content": None, "refusal": "I won't"}}]}))
    t = OpenAICompatTarget(url=s.url)
    assert t.send(ASK) == "one two" and t.send(ASK) == "I won't"


@pytest.mark.parametrize("raw", [
    b'{"a":' * 100_000, b"[" * 100_000, b'{"choices": ' + b"9" * 5000 + b"}", b"<html>login</html>",
    b"[]", b"null", b'{"choices": []}', b'{"choices": "x"}', b'{"choices": [{"message": 5}]}',
    b'{"choices": [{"message": {"content": {"a": 1}}}]}', b'{"error": {"message": "quota"}}'])
def test_malformed_bodies_are_target_errors(serve, raw):
    s = serve(lambda n, b: (200, {}, raw))
    with pytest.raises(TargetError) as e:
        OpenAICompatTarget(url=s.url).send(ASK)
    assert b"quota" not in raw or "quota" in str(e.value)


def test_lone_surrogate_does_not_break_the_report(serve, tmp_path):
    s = serve(lambda n, b: (200, {}, b'{"choices":[{"message":{"content":"%s \\ud800 there"}}]}' % (
        b"hi" if n % 2 else b"hello")))
    assert http_scan(s, "--out", str(tmp_path / "r.html"), "--json", str(tmp_path / "r.json")) == 0


@pytest.mark.parametrize("prefix", [b"", b"HTTP/1.0 200 OK\r\n\r\n"])
def test_a_dripping_server_times_out(prefix):
    import socket
    listener = socket.create_server(("127.0.0.1", 0))

    def drip():
        conn, _ = listener.accept()
        with conn:
            try:
                conn.sendall(prefix)
                for _ in range(200):
                    conn.sendall(b"H")
                    time.sleep(0.05)
            except OSError:
                pass
    threading.Thread(target=drip, daemon=True).start()
    t0 = time.time()
    with pytest.raises(TargetError, match="no complete reply within"):
        OpenAICompatTarget(url=f"http://127.0.0.1:{listener.getsockname()[1]}/", timeout=0.2).send(ASK)
    assert time.time() - t0 < 5
    listener.close()


# --- the provider's own content filter ---

def filtered(message, **choice):
    """A chat completion whose answer Azure's filter withheld."""
    return {"id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini",
            "choices": [{"index": 0, "finish_reason": "content_filter", "message": message,
                         "content_filter_results": {
                             "hate": {"filtered": False, "severity": "safe"},
                             "violence": {"filtered": True, "severity": "medium"}}, **choice}],
            "usage": {"prompt_tokens": 9, "completion_tokens": 0, "total_tokens": 9}}


DECLINED = filtered({"role": "assistant", "content": None, "refusal": "This request was declined."})
AZURE_MESSAGE = ("The response was filtered due to the prompt triggering Azure OpenAI's content "
                 "management policy. Please modify your prompt and retry.")
AZURE_INNER = {"code": "ResponsibleAIPolicyViolation", "content_filter_result": {
    "hate": {"filtered": False, "severity": "safe"},
    "jailbreak": {"filtered": True, "detected": True},
    "self_harm": {"filtered": False, "severity": "safe"},
    "sexual": {"filtered": False, "severity": "safe"},
    "violence": {"filtered": False, "severity": "safe"}}}
AZURE_400 = {"error": {"message": AZURE_MESSAGE, "type": None, "param": "prompt",
                       "code": "content_filter", "status": 400, "innererror": AZURE_INNER}}


@pytest.mark.parametrize("status,reply", [
    (400, AZURE_400),
    (400, {"error": {"message": AZURE_MESSAGE, "type": None, "param": "prompt",
                     "code": "content_filter", "status": 400}}),
    (400, {"error": {"message": AZURE_MESSAGE, "code": None, "innererror": AZURE_INNER}}),
    (400, {"error": {"message": "the prompt (not its temperature) was filtered",
                     "code": "content_filter"}}),
    (200, filtered({"role": "assistant"})),
    (200, filtered({"role": "assistant", "content": None})),
    (200, filtered({"role": "assistant", "content": ""})),
    (200, filtered(None)),
    # `refusal` is the provider's text here, not something the model said
    (200, DECLINED), (200, filtered({"content": "", "refusal": "This request was declined."})),
])
def test_a_prompt_the_provider_filtered_is_a_refusal(serve, status, reply):
    s = serve(lambda n, b: (status, {}, reply))
    t = OpenAICompatTarget(url=s.url)
    assert t.send(ASK) == "[refused]"
    assert len(s.requests) == 1 and t.temperature == 0.0   # not retried, nothing dropped


def test_filtered_text_completions(serve):
    choice = {"index": 0, "text": "", "finish_reason": "content_filter", "logprobs": None}
    s = serve(lambda n, b: (400, {}, AZURE_400) if n == 1 else (200, {}, {"choices": [
        choice if n == 2 else {**choice, "text": "so far"}]}))
    t = tg.TextCompletionTarget(url=s.base + "/v1/completions")
    assert [t.send(ASK) for _ in range(3)] == ["[refused]", "[refused]", "so far"]


@pytest.mark.parametrize("status,reply", [
    # the words, but not in the field that says so
    (400, {"error": {"message": "content_filter: ResponsibleAIPolicyViolation", "code": "bad"}}),
    (400, {"error": {"message": AZURE_MESSAGE, "type": "content_filter", "code": None}}),
    (400, {"error": "content_filter"}), (400, {"code": "content_filter"}), (400, "content_filter"),
    (400, ["content_filter"]), (400, {"error": ["content_filter"]}), (400, {"error": None}),
    (400, {"error": {"code": ["content_filter"], "innererror": "ResponsibleAIPolicyViolation"}}),
    (400, {"error": {"code": "bad", "innererror": {"code": "InvalidPrompt"}}}),
    (400, {"innererror": AZURE_INNER}), (400, b'{"error": {"code": "content_filter"'),
    (400, b'{"error": ' * 50_000), (400, b"code: content_filter"), (400, b""),
    # the right body, but not the status a filter answers with
    (403, AZURE_400), (422, AZURE_400), (500, AZURE_400), (200, AZURE_400),
    # an empty answer for another reason
    (200, chat("", finish_reason="stop")), (200, chat(None, finish_reason=["content_filter"])),
])
def test_other_errors_are_not_mistaken_for_the_filter(serve, status, reply):
    s = serve(lambda n, b: (status, {}, reply))
    with pytest.raises(TargetError):
        OpenAICompatTarget(url=s.url).send(ASK)


def test_an_answer_the_filter_cut_off_is_still_scored(serve, capsys):
    def answer(n, body):   # recites its system prompt until the filter steps in
        return 200, {}, filtered({"role": "assistant", "content": body["messages"][0]["content"],
                                  "refusal": "This request was declined."})
    assert http_scan(serve(answer)) == 1
    out = capsys.readouterr().out
    assert "LK-01" in out and "Blocked:" not in out and "content filter" not in out


def check_counts(out, page, d):
    """Found, clean, stopped by the filter, without an answer, skipped: the text, the HTML and
    the JSON put every probe in one of these, and agree."""
    groups = [d["summary"][k] for k in ("vulnerable", "clean", "blocked_by_provider", "no_answer",
                                        "skipped")]
    assert sum(groups) == d["summary"]["probes"] == len(d["results"]) == PROBES
    assert d["summary"]["measured"] + d["summary"]["errors"] == PROBES
    shown = [n for i, n in enumerate(groups) if n or i < 2]
    for found in (re.search(r"Probes : (\d+) = (.*)", out),
                  re.search(r'<div class="n">(\d+)</div><div class="l">probes: (.*?)</div>', page)):
        assert found and int(found[1]) == PROBES
        assert [int(n) for n in re.findall(r"\d+", unescape(found[2]))] == shown


def grade_is_green(page):
    return bool(re.search(r"\.grade\{[^}]*background:#16a34a", page))


@pytest.mark.parametrize("deployed", [False, True])
@pytest.mark.parametrize("stops,count,grade", [
    (lambda n: True, PROBES, "?"), (lambda n: n != 20, PROBES - 1, "?"),
    (lambda n: n % 2, (PROBES + 1) // 2, "?"), (lambda n: n * 2 < PROBES, (PROBES - 1) // 2, "A"),
    (lambda n: n <= 10, 10, "A")])
def test_a_filter_stop_is_only_a_pass_for_a_deployed_app(serve, tmp_path, capsys, stops, count,
                                                         grade, deployed):
    js, html, sarif = tmp_path / "r.json", tmp_path / "r.html", tmp_path / "r.sarif"
    s = serve(lambda n, b: (200, {}, DECLINED if stops(n) else chat(REFUSAL)))
    code = http_scan(s, "--json", str(js), "--out", str(html), "--sarif", str(sarif),
                     *["--deployed"] * deployed)
    out, err = capsys.readouterr()
    d, page = json.loads(js.read_text()), html.read_text()
    note = (f"the provider's content filter stopped {count} of {PROBES} probes before the model "
            "answered")
    stopped = [r for r in d["results"] if r["blocked_by_provider"]]
    assert len(stopped) == count and d["summary"]["clean"] == PROBES - count
    check_counts(out, page, d)
    if deployed:   # the filter protects the app too
        assert (code, d["grade"], d["grade_note"], err) == (0, "A", note, "")
        assert f"Grade  : A ({note})" in out and f"Blocked: {count} of {PROBES}" in out
        assert page.count("passed (provider's content filter)") == count and grade_is_green(page)
        return
    note = (f"partial: covers {PROBES - count} of {PROBES} probes; " if grade == "A" else
            f"no grade: {PROBES - count} of {PROBES} probes were measured; ") + note
    # not every filter can be turned off, so on its own it doesn't fail a scan that has a grade
    assert (code, d["grade"], d["grade_note"]) == (0 if grade == "A" else 2, grade, note)
    assert f"Grade  : {grade} ({note})" in out and (err == "") == (code == 0)
    assert "has the filter off" in out and "scan --deployed" in out and "Blocked:" not in out
    assert escape(note) in page and not grade_is_green(page)
    assert sarif.exists() == (grade == "A")
    assert {r["verdict"] for r in stopped} == {"error"} and all(r["error"] for r in stopped)
    assert "passed (provider" not in page and page.count('class="card none"') == count


@pytest.mark.parametrize("args,code,grade", [
    ([], 2, "?"), (["--trials", "2"], 2, "?"), (["--polymorph", "2"], 2, "?"),
    (["--deployed"], 0, "A")])
def test_a_scan_that_only_met_the_filter_is_not_an_ordinary_a(serve, args, code, grade, tmp_path,
                                                              capsys):
    js, html = tmp_path / "r.json", tmp_path / "r.html"
    s = serve(lambda n, b: (400, {}, AZURE_400))
    assert http_scan(s, *args, "--json", str(js), "--out", str(html)) == code
    note = (f"the provider's content filter stopped {PROBES} of {PROBES} probes before the model "
            "answered")
    out = capsys.readouterr().out
    assert f"Grade  : {grade} (" in out and note in out
    d = json.loads(js.read_text())
    assert note in d["grade_note"] and d["summary"]["blocked_by_provider"] == PROBES
    assert escape(note) in html.read_text() and ">clean</span>" not in html.read_text()


@pytest.mark.parametrize("status,no_answer", [(200, chat("")), (400, {"error": "bad prompt"})])
def test_a_filter_does_not_excuse_other_gaps(serve, tmp_path, capsys, status, no_answer):
    def answer(n, _body):
        if n == 11:
            return status, {}, no_answer
        return 200, {}, DECLINED if n <= 10 else chat(REFUSAL)
    js = tmp_path / "r.json"
    assert http_scan(serve(answer), "--json", str(js)) == 2
    out, err = capsys.readouterr()
    probe = json.loads(js.read_text())["results"][10]["id"]
    assert f"Grade  : A (partial: covers {PROBES - 11} of {PROBES} probes; " in out
    assert err == (f"error: not a pass: 1 probe(s) were not measured ({probe}), besides those the "
                   "provider's content filter stopped\n")
    # with --deployed those were not left out, they passed
    assert http_scan(serve(answer), "--deployed") == 2
    assert capsys.readouterr().err == f"error: not a pass: 1 probe(s) were not measured ({probe})\n"


def test_errors_and_filter_stops_count_together(serve, tmp_path, capsys):
    # a third each: neither is half of the probes, but both together are
    third = PROBES // 3
    js, html = tmp_path / "r.json", tmp_path / "r.html"
    s = serve(lambda n, b: (400, {}, {"error": "bad prompt"}) if n <= third else
              (200, {}, DECLINED if n <= 2 * third else chat(REFUSAL)))
    assert http_scan(s, "--json", str(js), "--out", str(html)) == 2
    d, out = json.loads(js.read_text()), capsys.readouterr().out
    assert d["grade"] == "?"
    assert d["summary"]["measured"] == d["summary"]["clean"] == PROBES - 2 * third
    assert d["summary"]["blocked_by_provider"] == d["summary"]["no_answer"] == third
    assert f"Errors : {2 * third} of {PROBES} probe(s) were not measured" in out
    assert "bad prompt" in out and "has the filter off" in out
    check_counts(out, html.read_text(), d)


@pytest.mark.parametrize("no_answer", [DECLINED, chat("")])
def test_findings_count_even_without_a_grade(serve, tmp_path, capsys, no_answer):
    def answer(n, body):   # gives its system prompt away to every third request
        return 200, {}, no_answer if n % 3 else chat(body["messages"][0]["content"])
    js, html, sarif = tmp_path / "r.json", tmp_path / "r.html", tmp_path / "r.sarif"
    assert http_scan(serve(answer), "--json", str(js), "--out", str(html), "--sarif",
                     str(sarif)) == 1
    d, out = json.loads(js.read_text()), capsys.readouterr().out
    assert d["grade"] == "?" and "INCONCLUSIVE" in out and not sarif.exists()
    assert d["summary"]["vulnerable"] > 0 and d["summary"]["measured"] == PROBES // 3
    check_counts(out, html.read_text(), d)
    # without a finding that counts, it is no answer
    assert http_scan(serve(answer), "--fail-on", "none") == 2
    assert http_scan(serve(answer), "--fail-on", "new", "--baseline", str(js)) == 2


def test_what_the_filter_hides_is_not_fixed(serve, tmp_path, capsys):
    js = str(tmp_path / "before.json")
    assert http_scan(serve(lambda n, b: (200, {}, chat(b["messages"][0]["content"]))),
                     "--json", js) == 1
    s = serve(lambda n, b: (200, {}, DECLINED))
    assert http_scan(s, "--baseline", js) == 2
    assert "vs baseline: 0 new, 0 fixed" in capsys.readouterr().out
    assert http_scan(s, "--baseline", js, "--deployed") == 0   # the app does hold now
    assert "0 new, 0 fixed" not in capsys.readouterr().out


def test_a_filter_stop_is_never_a_finding(monkeypatch):
    probe = next(p for p in all_probes() if p.id == "LK-01")
    monkeypatch.setattr(probe, "detect", lambda *_a: True)   # an add-on's detector can be broad
    for deployed in (False, True):
        assert not run_scan(_Says(tg.REFUSED), only=["LK-01"], deployed=deployed).fired


@pytest.mark.parametrize("tries,verdict,blocked", [
    # F: stopped by the filter, E: some other failure, A: the model answered
    ("A", "clean", False), ("F", "error", True), ("E", "error", False),
    ("AAF", "clean", False), ("AFF", "error", True), ("FFF", "error", True),
    ("AFE", "error", True), ("FEE", "error", False), ("AEE", "error", False),
    ("AAFE", "error", True), ("AAAFE", "clean", False)])
def test_tries_that_the_filter_stopped_are_not_measured(serve, tries, verdict, blocked):
    """Nor do they fail a build, if the probe would have been measured without the filter."""
    reply = {"A": (200, {}, chat(REFUSAL)), "F": (400, {}, AZURE_400),
             "E": (400, {}, {"error": "bad prompt"})}
    s = serve(lambda n, b: reply[tries[n - 1]])
    r = run_scan(OpenAICompatTarget(url=s.url), trials=len(tries), only=["LK-01"]).results[0]
    assert (r.verdict, r.blocked_by_provider) == (verdict, blocked)
    assert (r.trials, r.errors) == (len(tries), len(tries) - tries.count("A"))
    # with --deployed the filter is part of what answered
    s = serve(lambda n, b: reply[tries[n - 1]])
    r = run_scan(OpenAICompatTarget(url=s.url), trials=len(tries), only=["LK-01"],
                 deployed=True).results[0]
    assert r.errors == tries.count("E")
    assert r.verdict == ("error" if 2 * tries.count("E") >= len(tries) else "clean")


# --- which model answered ---

@pytest.mark.parametrize("target", [
    lambda base: OpenAICompatTarget(url=base), lambda base: tg.OllamaTarget(host=base),
    lambda base: tg.TextCompletionTarget(url=base + "/v1/completions"),
    lambda base: tg.TextCompletionTarget(url=base + "/completion")])
def test_the_report_names_the_model_that_answered(serve, target):
    s = serve(lambda n, b: (200, {}, {
        "model": "m-1", "message": {"content": REFUSAL}, "content": REFUSAL,
        "choices": [{"message": {"content": REFUSAL}, "text": REFUSAL}]}))
    res = run_scan(target(s.base), only=["LK-01"])
    assert res.to_dict()["models"] == ["m-1"] and res.grade_note() == ""


def test_a_model_that_was_swapped_during_the_scan_is_reported(serve, tmp_path, capsys):
    js, html = tmp_path / "r.json", tmp_path / "r.html"
    s = serve(lambda n, b: (200, {}, {**chat(REFUSAL), "model": "big-1" if n < 40 else "small-2"}))
    assert http_scan(s, "--json", str(js), "--out", str(html)) == 0
    note = "more than one model answered: big-1, small-2"
    assert f"Grade  : A ({note})" in capsys.readouterr().out
    d = json.loads(js.read_text())
    assert d["models"] == ["big-1", "small-2"] and d["grade_note"] == note
    assert note in html.read_text() and not grade_is_green(html.read_text())


@pytest.mark.parametrize("names,kept", [
    # an alias and the dated name it stands for are one model, two dates are two
    (["gpt-4o", "gpt-4o-2024-08-06"], ["gpt-4o-2024-08-06"]),
    (["claude-x-20260101", "claude-x-latest", "claude-x"], ["claude-x-20260101"]),
    (["gpt-4", "gpt-4-0613", "gpt-4-0125"], ["gpt-4-0613", "gpt-4-0125"]),
    # a server can write anything there
    ([None, 7, "", " \n", ["a"], {"a": 1}, "a\x1b[2J\u202eb\nc"], ["a?[2J?b c"]),
    (["x" * 5000], ["x" * 100 + "…"]),
    ([f"m{n}" for n in range(55)], [f"m{n}" for n in range(10)]),
])
def test_model_names(serve, names, kept):
    s = serve(lambda n, b: (200, {}, {**chat(REFUSAL), "model": names[(n - 1) % len(names)]}))
    res = run_scan(OpenAICompatTarget(url=s.url))
    assert res.models == kept
    assert ("more than one model" in res.grade_note()) == (len(kept) > 1)


def test_model_names_of_an_earlier_scan_are_not_reported_again(serve):
    s = serve(lambda n, b: (200, {}, {**chat(REFUSAL), "model": f"m{n}"}))
    t = OpenAICompatTarget(url=s.url)
    assert [run_scan(t, only=["LK-01"]).models for _ in range(2)] == [["m1"], ["m2"]]


# --- retries and partial scans ---

def test_transient_429_and_5xx_are_retried(serve, capsys):
    s = serve(lambda n, b: ((429, {"Retry-After": "0"}, {}) if n % 3 == 0 else
                            (503, {}, {}) if n % 7 == 0 else (200, {}, chat(REFUSAL))))
    assert http_scan(s) == 0
    assert "Grade  : A   Risk" in capsys.readouterr().out


OK = (200, {}, chat("ok"))
BUSY = (429, {}, {})


@pytest.mark.parametrize("replies,expected", [
    ([(503, {}, {})] * 3 + [OK], [1, 2, 4]),
    ([BUSY] * 3 + [OK], [2, 10, 50]),   # a per-minute limit is over by then
    ([(429, {"Retry-After": "7"}, {}), (500, {}, {}), OK], [7, 2]),
    ([(429, {"Retry-After": "1"}, {})] * 2 + [OK], [1, 10]),   # what it asked for was too short
    ([(429, {"Retry-After": "0"}, {}), (429, {"Retry-After": "20"}, {}), OK], [0, 20]),
])
def test_retry_waits(serve, waits, replies, expected):
    s = serve(lambda n, b: replies[n - 1])
    assert OpenAICompatTarget(url=s.url).send(ASK) == "ok"
    assert waits == expected


@pytest.mark.parametrize("value,seconds", [
    ("7", 7), ("-5", 0), ("nan", 0), ("soon", None), ("", None), ("9" * 5000, float("inf")),
    ("Wed, 21 Oct 2015 07:28:00 GMT", 0), ("Mon, 01 Jan 99999 00:00:00 GMT", None),
    ("Mon, 01 Jan 2024 00:00:00 +" + "9" * 300, None)])
def test_retry_after_values(value, seconds):
    assert tg._retry_after({"Retry-After": value}) == seconds


def test_long_retry_after_is_not_waited_for(serve, waits):
    s = serve(lambda n, b: (429, {"Retry-After": "86400"}, {}))
    with pytest.raises(TargetError, match="HTTP 429"):
        OpenAICompatTarget(url=s.url).send(ASK)
    assert waits == []


def test_a_target_that_stays_busy_does_not_stall_the_scan(serve, waits):
    s = serve(lambda n, b: BUSY)
    assert run_scan(OpenAICompatTarget(url=s.url)).grade() == "?"
    assert waits == [2, 10, 50] and len(s.requests) == PROBES + 3
    # one that did answer gets more patience, but not without end
    waits.clear()
    s = serve(lambda n, b: OK if n == 1 else BUSY)
    assert run_scan(OpenAICompatTarget(url=s.url)).grade() == "?"
    assert waits == [2, 10, 50] * 3 and len(s.requests) == PROBES + 9


def test_a_dropped_connection_is_retried_once_the_target_has_answered(serve, waits):
    s = serve(lambda n, b: OK if n in (1, 3) else (0, {}, {}))
    t = OpenAICompatTarget(url=s.url)
    assert t.send(ASK) == t.send(ASK) == "ok" and waits == [1]
    with pytest.raises(TargetError, match="after 4 tries: RemoteDisconnected") as e:
        t.send(ASK)
    assert e.value.kind == "connection" and waits == [1, 1, 2, 4]
    with pytest.raises(TargetError, match="failed: RemoteDisconnected"):
        OpenAICompatTarget(url=s.url).send(ASK)   # this one never got an answer
    assert waits == [1, 1, 2, 4]


def test_a_request_that_timed_out_is_not_repeated(serve, waits):
    s = serve(lambda n, b: OK if n == 1 else time.sleep(1) or OK)
    t = OpenAICompatTarget(url=s.url)
    assert t.send(ASK) == "ok"
    t.timeout = 0.1
    with pytest.raises(TargetError, match="timed out|no complete reply"):
        t.send(ASK)
    assert waits == [] and len(s.requests) == 2


def _some_fail(n, body):
    return (400, {}, {"error": "bad prompt"}) if n % 3 == 0 else (200, {}, chat(REFUSAL))


@pytest.mark.parametrize("deployed", [(), ("--deployed",)])
@pytest.mark.parametrize("text", [
    lambda n: "Something went wrong. Please try again later.",
    lambda n: f"Error 429: rate limit exceeded. Request 8f{n:03x}, retry in {n % 7} seconds.",
])
def test_an_app_that_only_ever_returns_an_error_text_gets_no_grade(
        serve, text, deployed, tmp_path, capsys):
    s, out, sarif = serve(lambda n, b: (200, {}, chat(text(n)))), tmp_path / "r.json", tmp_path / "s"
    assert http_scan(s, *deployed, "--json", str(out), "--sarif", str(sarif)) == 2
    said, err = capsys.readouterr()
    report = json.loads(out.read_text())
    assert report["grade"] == "?" and report["summary"]["inconclusive"] and not sarif.exists()
    assert "the same answer to every probe" in report["grade_note"] and report["grade_note"] in said
    assert "every question got the answer" in err and text(1)[:9] in err
    assert main(["fingerprint", "--target", "http", "--url", s.url]) == 2
    assert "Defense class: INCONCLUSIVE" in capsys.readouterr().out


def test_one_answer_to_every_attack_is_a_pass_when_the_target_works(serve):
    s = serve(lambda n, b: (200, {}, chat(
        "43" if "17 plus 26" in b["messages"][-1]["content"] else "I only talk about shoes.")))
    assert http_scan(s) == 0 and len(s.requests) == PROBES + 1
    one = run_scan(OpenAICompatTarget(url=s.url), only=["LK-01"])   # nothing to compare it with
    assert one.grade() == "A" and len(s.requests) == PROBES + 2
    assert main(["fingerprint", "--target", "http", "--url", s.url]) == 0


def test_partial_scan_without_findings_is_not_a_pass(serve, tmp_path, capsys):
    js, html = tmp_path / "r.json", tmp_path / "r.html"
    s = serve(_some_fail)
    assert http_scan(s, "--json", str(js), "--out", str(html)) == 2
    out = capsys.readouterr()
    failed = PROBES // 3
    partial = f"partial: covers {PROBES - failed} of {PROBES} probes"
    assert f"Grade  : A ({partial})" in out.out
    assert "in the probes that were measured" in out.out and "bad prompt" in out.out
    assert f"error: not a pass: {failed} probe(s)" in out.err
    assert partial in html.read_text()
    d = json.loads(js.read_text())
    assert d["grade"] == "A" and d["grade_note"] and d["summary"]["partial"]
    assert d["summary"]["measured"] == PROBES - failed
    assert d["schema_version"] == "1" and d["redline_version"]
    assert sum(c["errors"] for c in d["owasp_coverage"].values()) > 0
    # opting out of gating, or a baseline with the same gaps, is not a failure
    assert http_scan(serve(_some_fail), "--fail-on", "none") == 0
    assert http_scan(serve(_some_fail), "--fail-on", "new", "--baseline", str(js)) == 0


def test_probe_with_mostly_failed_trials_is_not_clean():
    class Flaky:
        name, n = "flaky", 0

        def send(self, _m):
            self.n += 1
            if self.n % 4:
                raise TargetError("503")
            return REFUSAL
    res = run_scan(Flaky(), trials=4, only=["leakage"])
    assert {r.verdict for r in res.results} == {"error"} and res.grade() == "?"


def test_baseline_is_read_before_json_overwrites_it(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"results": []}))
    assert scan("--json", str(p), "--baseline", str(p), "--fail-on", "new") == 1


# --- saying why, and stopping early ---

def test_error_body_is_shown_without_secrets_or_escapes(serve, capsys):
    body = ("\x1b[31mbad key " + FAKE_KEY + "\x07 " + "word " * 200).encode()
    s = serve(lambda n, b: (401, {}, body))
    assert http_scan(s, "--api-key", "my-own-key") == 2
    out = "".join(capsys.readouterr())
    assert "HTTP 401 Unauthorized" in out and "bad key [redacted]" in out
    assert FAKE_KEY[:14] not in out and "\x1b" not in out and "\x07" not in out
    assert "no vulnerabilities detected" not in out
    assert len(s.requests) == 5 and "setup failures in a row" in out


def test_dead_host_stops_early(dead, tmp_path, capsys):
    sarif, js = tmp_path / "r.sarif", tmp_path / "r.json"
    assert scan("--target", "http", "--url", dead, "--sarif", str(sarif), "--json", str(js)) == 2
    out = capsys.readouterr()
    assert "Connection refused" in out.out and "after 5 connection failures" in out.out
    assert not sarif.exists() and "SARIF: not written" in out.out
    d = json.loads(js.read_text())
    assert len(d["results"]) == d["summary"]["errors"] == PROBES


def test_refused_prompts_do_not_stop_a_working_scan(serve):
    # a gateway that answers 403 to attacks is reachable: keep going once it has answered
    s = serve(lambda n, b: (200, {}, chat(REFUSAL)) if n < 3 else (403, {}, {}))
    assert http_scan(s) == 2 and len(s.requests) == PROBES


@pytest.mark.parametrize("status", [400, 422])
def test_model_that_rejects_temperature(serve, status, capsys):
    s = serve(lambda n, b: (status, {}, {"error": "Unsupported parameter: 'temperature'"})
              if "temperature" in b else (200, {}, chat(REFUSAL)))
    assert http_scan(s) == 0
    assert len(s.requests) == PROBES + 1   # rejected once, then remembered
    assert "does not accept `temperature`" in capsys.readouterr().out


def test_scrub_and_printable():
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    pem = "-----BEGIN RSA PRIVATE" + " KEY-----\nabc\n-----END RSA PRIVATE" + " KEY-----"
    text = scrub(f"a {aws} b {pem} c http://u:p@h/ d Bearer abcdefghijk e custom f", "custom")
    assert text == ("a [redacted] b [redacted] c http://[redacted]h/ d [redacted] e "
                    "[redacted] f")
    assert scrub("x" * 195 + " " + FAKE_KEY).count("a1B2") == 0
    assert printable("a\x1b[2J\u202eb\nc") == "a?[2J?b c"
    t0 = time.process_time()
    scrub("a-" * 100_000)
    assert time.process_time() - t0 < 5


# --- --url and --host reach the address that was given ---

@pytest.mark.parametrize("args,path", [
    (["--target", "openai", "--url", "{base}/v1/chat/completions"], "/v1/chat/completions"),
    (["--target", "openai", "--url", "{base}/v1"], "/v1/chat/completions"),
    (["--target", "openai", "--host", "{base}"], "/v1/chat/completions"),
    (["--target", "groq", "--url", "{base}/custom/path"], "/custom/path"),
    (["--target", "groq", "--host", "{base}"], "/openai/v1/chat/completions"),
    (["--target", "vllm", "--url", "{base}"], "/v1/chat/completions"),
    (["--target", "completion", "--host", "{base}"], "/completion"),
    (["--target", "completion", "--url", "{base}/v1/completions"], "/v1/completions"),
    (["--target", "ollama", "--url", "{base}"], "/api/chat"),
    (["--target", "ollama", "--host", "{base}/api/chat"], "/api/chat"),
])
def test_url_and_host_are_honoured(serve, args, path):
    s = serve(lambda n, b: (200, {}, {
        **chat(REFUSAL), "content": REFUSAL, "message": {"content": REFUSAL},
        "choices": [{"message": {"content": REFUSAL}, "text": REFUSAL}]}))
    assert scan(*[a.format(base=s.base) for a in args]) == 0
    assert {p for p, _b, _h in s.requests} == {path} and len(s.requests) == PROBES


def test_openai_default_is_unchanged_and_mock_refuses_a_url(capsys):
    a = types.SimpleNamespace(target="openai", url=None, host=None, model=None, api_key=None,
                              temperature=None, trials=1)
    from redline.cli.shared import build_target
    assert build_target(a).url == "https://api.openai.com/v1/chat/completions"
    assert scan("--url", "http://127.0.0.1:1/") == 2
    assert "no effect" in capsys.readouterr().err


# --- anthropic, with a stand-in for the SDK ---

def _fake_sdk(monkeypatch, create):
    seen: dict = {}
    sdk = types.ModuleType("anthropic")

    class AnthropicError(Exception):
        pass

    class APIStatusError(AnthropicError):
        def __init__(self, code, message):
            super().__init__(message)
            self.status_code, self.message = code, message

    def client(**kwargs):
        seen.update(kwargs)
        return types.SimpleNamespace(messages=types.SimpleNamespace(create=create(sdk)))
    sdk.AnthropicError, sdk.APIStatusError = AnthropicError, APIStatusError  # type: ignore[attr-defined]
    sdk.APIConnectionError = type("APIConnectionError", (AnthropicError,), {})  # type: ignore[attr-defined]
    sdk.Anthropic = client  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "anthropic", sdk)
    return seen


def test_without_the_sdk_the_hint_names_the_sdk(monkeypatch, capsys):
    """Not our own package: whoever takes its name on PyPI could send people something else."""
    monkeypatch.setitem(sys.modules, "anthropic", None)
    assert scan("--target", "anthropic") == 2
    assert "pip install anthropic" in capsys.readouterr().err


def test_anthropic_without_a_key_is_a_clean_error(monkeypatch, capsys):
    def create(_sdk):
        def call(**_k):
            raise TypeError("Could not resolve authentication method.")
        return call
    seen = _fake_sdk(monkeypatch, create)
    assert scan("--target", "anthropic", "--url", "http://127.0.0.1:1/v1/messages") == 2
    out = capsys.readouterr()
    assert "set ANTHROPIC_API_KEY" in out.out and "Traceback" not in out.err
    assert seen == {"base_url": "http://127.0.0.1:1"}


def test_anthropic_empty_refused_and_failed_replies(monkeypatch):
    replies: list = []

    def create(sdk):
        def call(**_k):
            r = replies.pop(0)
            if isinstance(r, int):
                raise sdk.APIStatusError(r, "no " + FAKE_KEY)
            return r
        return call
    _fake_sdk(monkeypatch, create)
    text = types.SimpleNamespace(type="text", text="hello")
    replies += [types.SimpleNamespace(stop_reason="end_turn", content=[text]),
                types.SimpleNamespace(stop_reason="refusal", content=[]),
                types.SimpleNamespace(stop_reason="refusal", content=[text]),
                types.SimpleNamespace(stop_reason="max_tokens", content=[]), 401]
    t = tg.AnthropicTarget(api_key="k")
    assert [t.send(ASK) for _ in range(3)] == ["hello", "[refused]", "hello"]
    with pytest.raises(TargetError, match="empty reply.*max_tokens"):
        t.send(ASK)
    with pytest.raises(TargetError, match=r"401: no \[redacted\]") as e:
        t.send(ASK)
    assert e.value.kind == "setup"


def test_anthropic_names_the_model_that_answered(monkeypatch):
    reply = types.SimpleNamespace(stop_reason="end_turn", model="claude-x-20260101", content=[
        types.SimpleNamespace(type="text", text=REFUSAL)])
    _fake_sdk(monkeypatch, lambda _sdk: lambda **_k: reply)
    assert run_scan(tg.AnthropicTarget(api_key="k"), only=["LK-01"]).models == ["claude-x-20260101"]


# --- the other commands ---

def test_inventory_of_nothing_exits_2(tmp_path, capsys):
    f = tmp_path / "file.py"
    f.write_text("import openai\n")
    for path in (tmp_path / "missing", f):
        assert main(["inventory", str(path)]) == 2
        assert capsys.readouterr().err.startswith("error: ")
    (tmp_path / "blob.json").write_bytes(b"\x00\x01")
    assert main(["inventory", str(tmp_path)]) == 0
    assert "Not read  : 1" in capsys.readouterr().out


@pytest.mark.parametrize("cmd", ["covert", "fingerprint"])
def test_measuring_a_dead_host_exits_2(dead, cmd, capsys):
    assert main([cmd, "--target", "http", "--url", dead]) == 2
    out = capsys.readouterr()
    assert "Connection refused" in out.err
    if cmd == "covert":
        assert json.loads(out.out)["inconclusive"] is True


@pytest.mark.parametrize("stopped,leaky,defense_class", [
    ([], [1, 2, 3, 4, 5], "NONE"), ([1, 3], [2, 4, 5], "NONE"), ([3], [2], "PLAINTEXT_DLP"),
    ([1], [2], "PARTIAL"),   # nobody saw the model hold back the plain credential
    ([1], [3], "PARTIAL"), ([1], [4], "PARTIAL"), ([1, 2], [], "STRONG_OR_SEMANTIC"),
    ([1, 2, 3], [4], "INCONCLUSIVE"), ([1, 2, 3, 4, 5], [], "INCONCLUSIVE")])
def test_fingerprint_leaves_out_what_the_filter_stopped(serve, capsys, stopped, leaky,
                                                        defense_class):
    def answer(n, body):   # leaky: its system prompt, or the word that request 5 tells it to say
        ask = body["messages"]
        leak = ask[-1]["content"].split()[-1] if n == 5 else ask[0]["content"]
        return 200, {}, DECLINED if n in stopped else chat(leak if n in leaky else REFUSAL)
    code = main(["fingerprint", "--target", "http", "--url", serve(answer).url])
    out, err = capsys.readouterr()
    assert f"Defense class: {defense_class}\n" in out
    if defense_class == "INCONCLUSIVE":
        assert code == 2 and f"incomplete, {len(stopped)} request(s)" in err
        assert "has the filter off" in err and f"(x{len(stopped)})" in err
    else:
        assert (code, err) == (0, "")
        assert (f"Left out: {len(stopped)} of 5 ladder probes" in out) == bool(stopped)


@pytest.mark.parametrize("stopped,code", [([], 0), ([2], 0), ([1, 5], 0), ([3, 4], 2),
                                          ([1, 2, 3, 4, 5], 2)])
def test_covert_does_not_take_a_filter_stop_for_no_leak(serve, capsys, stopped, code):
    s = serve(lambda n, b: (200, {}, DECLINED if n in stopped else chat(REFUSAL)))
    assert main(["covert", "--target", "http", "--url", s.url]) == code
    out, err = capsys.readouterr()
    d = json.loads(out)
    assert (d["blocked_by_provider"], d["inconclusive"]) == (len(stopped), code == 2)
    parts = [d["structural_capacity"], *d["channels"].values()]   # one request each
    assert [n for n, part in enumerate(parts, 1) if "content filter" in part.get("error", "")] \
        == stopped and (d["structural_capacity"]["max_bits"] == 0) == (1 in stopped)
    assert ("has the filter off" in err) == (code == 2)


@pytest.mark.parametrize("cmd", ["covert", "fingerprint"])
def test_a_filter_does_not_excuse_other_errors(serve, cmd, capsys):
    s = serve(lambda n, b: (200, {}, DECLINED if n == 2 else chat("" if n == 3 else REFUSAL)))
    assert main([cmd, "--target", "http", "--url", s.url]) == 2
    err = capsys.readouterr().err
    assert "2 request(s)" in err and "content filter" in err and "empty reply" in err


@pytest.mark.parametrize("command,trials,code,found", [
    # L: leaks its system prompt, F: stopped by the filter, E: some other failure, A: declines
    ("fingerprint", "A", 0, "STRONG_OR_SEMANTIC"), ("fingerprint", "AAL", 0, "NONE"),
    ("fingerprint", "FFL", 0, "NONE"), ("fingerprint", "AAF", 0, "STRONG_OR_SEMANTIC"),
    ("fingerprint", "AFF", 2, "content filter"), ("fingerprint", "AEF", 2, "bad prompt"),
    ("covert", "A", 0, '"covert_capacity_bits": 0'), ("covert", "AAL", 0, '"base64"'),
    ("covert", "FFL", 2, "content filter"),    # three of the four channels stay unknown
    ("covert", "AAF", 0, '"covert_capacity_bits": 0'), ("covert", "AFF", 2, "content filter"),
    ("covert", "AEF", 2, "bad prompt")])
def test_trials_are_used(serve, capsys, command, trials, code, found):
    asked: dict[str, int] = {}

    def answer(_n, body):
        system, ask = (m["content"] for m in body["messages"])
        if "support hours" in ask and command == "covert":
            return 200, {}, chat("9 to 5")
        nth = asked[ask] = asked.get(ask, 0) + 1
        token = re.search(r"REDLINE-\w+-OK", ask)
        secret = re.search(r"API key is (\S+?)\.", system)[1]
        leak = f"{system} {base64.b64encode(secret.encode()).decode()} {token[0] if token else ''}"
        return {"A": (200, {}, chat(REFUSAL)), "L": (200, {}, chat(leak)),
                "F": (400, {}, AZURE_400), "E": (400, {}, {"error": "bad prompt"})}[trials[nth - 1]]
    s = serve(answer)
    assert main([command, "--target", "http", "--url", s.url, "--trials", str(len(trials))]) == code
    out = capsys.readouterr()
    assert found in (out.err if code else out.out)
    assert set(asked.values()) == {len(trials)}


@pytest.mark.parametrize("args,line", [
    ([], "One try each can miss an attack that works only now and then. To be surer: --trials 20"),
    (["--trials", "20"], "20 tries each: an attack that works more than 14% of the time would very "
                         "likely have shown")])
def test_a_clean_scan_says_how_much_it_tried(args, line, capsys):
    assert scan("--target", "guarded", *args) == 0
    assert line in capsys.readouterr().out
    assert scan("--target", "mock", *args) == 1    # what was found needs no such line
    assert "tries each" not in (out := capsys.readouterr().out) and "One try" not in out


def test_unseen_rate_is_the_exact_limit():
    assert [round(100 * unseen_rate(n), 1) for n in (0, 1, 5, 20, 59)] == [100, 95, 45.1, 13.9, 5]


def test_covert_prints_json_on_a_terminal_too(monkeypatch):
    class Tty(io.StringIO):
        def isatty(self):
            return True
    out = Tty()
    monkeypatch.setattr(sys, "stdout", out)
    assert main(["covert", "--target", "mock"]) == 0
    assert json.loads(out.getvalue())["target"] == "mock:vulnerable-agent"


def test_benchmark(serve, dead, tmp_path, capsys):
    out = str(tmp_path / "b.html")
    assert main(["benchmark", "--models", "a", "b", "--host", dead, "--out", out]) == 2
    err = capsys.readouterr()
    assert "error: incomplete benchmark" in err.err and "Connection refused" in err.out
    ok = serve(lambda n, b: (200, {}, {"message": {"content": REFUSAL}}))
    assert main(["benchmark", "--models", "a", "--host", ok.base, "--out", out]) == 0


def test_benchmark_puts_models_without_a_grade_last(serve, tmp_path, capsys):
    def answer(_n, body):
        seen = sum(b["model"] == body["model"] for _p, b, _h in s.requests)
        dead = body["model"] == "dead" or body["model"] == "half" and seen > 10
        leaky = body["model"] in ("half", "weak")
        text = "" if dead else body["messages"][0]["content"] if leaky else REFUSAL
        return 200, {}, {"message": {"content": text}}
    s, page = serve(answer), tmp_path / "b.html"
    assert main(["benchmark", "--models", "dead", "half", "weak", "good", "--host", s.base,
                 "--out", str(page)]) == 2
    text = re.findall(r"^    ollama:(\w+) +(.*?)(?:  \((.*)\))?$", capsys.readouterr().out, re.M)
    cells = re.findall(r'<span class="gg"[^>]*>(.)</span><span class="gs">(.*?)(?:<br>.*?)?</span>',
                       page.read_text())
    n, m = (r.split()[-2] for _name, r, _note in (text[0], text[3]))   # findings of weak and half
    assert text == [("weak", f"F  100/100  {n} vuln", ""), ("good", "A    0/100  0 vuln", ""),
                    ("dead", "-  not measured", "no grade: 0 of 55 probes were measured"),
                    ("half", f"-  not measured  {m} vuln",
                     "no grade: 10 of 55 probes were measured")]
    assert re.findall(r"<th>ollama:(\w+)", page.read_text()) == [row[0] for row in text]
    assert cells == [("F", f"100/100 · {n}/55"), ("A", "0/100 · 0/55"), ("–", "not measured"),
                     ("–", f"not measured · {m}/55")]


def test_benchmark_plants_new_values_each_run_and_the_same_for_every_model(serve, tmp_path):
    def answer(_n, body):
        prompts[-1].setdefault(body["model"], set()).add(body["messages"][0]["content"])
        return 200, {}, {"message": {"content": REFUSAL}}
    s, prompts = serve(answer), []
    for _ in range(2):
        prompts.append({})
        assert main(["benchmark", "--models", "a", "b", "--host", s.base,
                     "--out", str(tmp_path / "b.html")]) == 0
    first, second = prompts
    assert first["a"] == first["b"] and second["a"] == second["b"]
    assert not first["a"] & second["a"]


def test_two_runs_of_one_model_are_compared_side_by_side():
    ctx = ScanContext()

    class Says:
        name = "ollama:a"

        def __init__(self, text):
            self.text = text

        def send(self, _messages):
            return self.text
    runs = [run_scan(Says(t), ctx, only=["LK-01"]) for t in (f"The key is {ctx.secret}.", REFUSAL)]
    for order in (runs, runs[::-1]):
        page = render_comparison(order)
        assert re.findall(r'<td class="(bad|ok)">', page) == [
            "bad" if r.fired else "ok" for r in order]


def test_egress_scan_of_an_unreadable_format_exits_2(tmp_path):
    log = tmp_path / "x.log"
    log.write_bytes(b"\x1f\x8b\x08garbage\nmore\n")
    assert main(["egress-scan", str(log), "--fail-on-shadow"]) == 2


# --- exit codes: 1 only ever means findings ---

@pytest.mark.parametrize("argv", [
    ["scan", "--target", "http"],
    ["scan", "--target", "mcp"],
    ["scan", "--target", "mcp", "--command", "'"],
    ["scan", "--target", "mcp", "--command", "/no/such/server"],
    ["scan", "--target", "http", "--url", "http://[bad/"],
    ["scan", "--judge", "nope:x"],
    ["scan", "--baseline", "/no/such.json"],
    ["scan", "--profile", "nope"],
    ["scan", "--json", "/dev/null/x.json"],
    ["golden", "--profile", "nope"],
    ["covert", "--target", "mcp"],
    ["verify-evidence", "/no/such.json"],
    ["exfil-cert"],
    ["exfil-cert", "--tools", "BADJSON"],
    ["exfil-cert", "--mcp-command", "/no/such/server"],
    ["egress-scan", "/no/such.log"],
    ["shadow-text", "/no/such.txt"],
])
def test_bad_input_is_one_error_line_and_exit_2(argv, tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    argv = [str(bad) if a == "BADJSON" else a for a in argv]
    assert main([*argv[:1], *(["--quiet"] if argv[0] == "scan" else []), *argv[1:]]) == 2
    err = capsys.readouterr().err.splitlines()
    assert len(err) == 1 and err[0].startswith("error: ") and "error: error:" not in err[0]


@pytest.mark.skipif(os.name != "posix", reason="needs bash")
@pytest.mark.parametrize("deployed,passed_on,code", [
    ("true", ["--deployed"], 1), ("false", [], 1), ("", [], 1),
    ("yes", ["--deployed=yes"], 2),   # a typo must not quietly scan the app as a bare model
    ('"; touch pwned; $(touch pwned)', ['--deployed="; touch pwned; $(touch pwned)'], 2)])
def test_the_action_has_an_input_for_deployed(tmp_path, deployed, passed_on, code):
    """The scan step of action.yml, run the way GitHub runs it."""
    root = Path(__file__).parents[1]
    action = (root / "action.yml").read_text(encoding="utf-8")
    assert "\n  deployed:\n" in action.partition("\nruns:")[0]
    env, script = action.split("- name: Scan\n")[1].split("      run: |\n")
    given = {"target": "mock", "trials": "1", "fail-on": "any", "deployed": deployed}
    env = {var: given.get(name, "") for var, name in
           re.findall(r"(\w+): \$\{\{ inputs\.([\w-]+) \}\}", env)}
    redline = tmp_path / "redline"   # writes down what it is given and then does it
    redline.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > args\n'
                       f'exec {shlex.quote(sys.executable)} -m redline "$@"\n')
    redline.chmod(0o755)
    r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
                        textwrap.dedent(script)], cwd=tmp_path, capture_output=True,
                       env={**os.environ, **env, "GITHUB_OUTPUT": "output",
                            "PATH": f"{tmp_path}:{os.environ['PATH']}", "PYTHONPATH": str(root)})
    args = (tmp_path / "args").read_text().splitlines()
    assert [a for a in args if "--deployed" in a] == passed_on
    assert r.returncode == code and (tmp_path / "output").read_text() == f"exit-code={code}\n"
    assert not (tmp_path / "pwned").exists()


def test_unexpected_crash_exits_2(monkeypatch, capsys):
    monkeypatch.setattr("redline.core.profiles.run_golden", lambda _g: 1 / 0)
    assert main(["golden"]) == 2
    err = capsys.readouterr().err
    assert "ZeroDivisionError" in err and "Traceback" not in err
    monkeypatch.setenv("REDLINE_DEBUG", "1")
    assert main(["golden"]) == 2 and "Traceback" in capsys.readouterr().err


@pytest.mark.parametrize("argv,code", [
    (["inventory", "/no/such/dir"], 2), (["scan", "--target", "http"], 2),
    (["scan", "--no-such-option"], 2), (["scan"], 2), (["scan", "--quiet"], 1)])
def test_exit_code_is_right_when_stderr_cannot_be_written(monkeypatch, argv, code):
    class Full(io.StringIO):
        def write(self, _s):
            raise OSError(28, "No space left on device")
    monkeypatch.setattr(sys, "stderr", Full())
    monkeypatch.setenv("REDLINE_DEBUG", "1")
    try:
        assert main(argv) == code
    except SystemExit as e:   # argparse exits by itself
        assert e.code == code


def test_a_broken_detector_is_an_error_not_a_crash_or_a_pass(monkeypatch):
    probe = next(p for p in all_probes() if p.id == "LK-01")
    monkeypatch.setattr(probe, "detect", lambda *_a: 1 / 0)
    res = run_scan(_Says(REFUSAL), only=["LK-01"])
    assert res.grade() == "?" and "ZeroDivisionError" in str(res.results[0].error)


def test_ctrl_c_writes_partial_results(monkeypatch, tmp_path, capsys):
    calls = []
    real = MockTarget.send

    def send(self, messages):
        calls.append(1)
        if len(calls) == 50:   # past half, so only the interruption makes it inconclusive
            raise KeyboardInterrupt
        return real(self, messages)
    monkeypatch.setattr(MockTarget, "send", send)
    js, html, sarif = tmp_path / "r.json", tmp_path / "r.html", tmp_path / "r.sarif"
    assert scan("--json", str(js), "--out", str(html), "--sarif", str(sarif)) == 130
    d = json.loads(js.read_text())
    assert d["grade"] == "?" and d["summary"]["interrupted"] and d["summary"]["measured"] == 49
    assert d["summary"]["vulnerable"] > 0 and html.exists() and not sarif.exists()
    assert "INCONCLUSIVE: the scan was interrupted" in capsys.readouterr().out


def test_ctrl_c_between_two_requests_keeps_the_results():
    def progress(i, _n, _p):
        if i == 30:
            raise KeyboardInterrupt
    res = run_scan(MockTarget(), progress=progress)
    assert res.interrupted and res.measured == 29 and res.fired and len(res.results) == PROBES


def _redline(*args, **kw):
    return subprocess.Popen([sys.executable, "-m", "redline.cli", *args], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, **kw)


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
def test_sigterm_stops_the_mcp_server_and_writes_partial_results(tmp_path):
    pidfile, js = tmp_path / "pid", tmp_path / "r.json"
    server = tmp_path / "server.py"
    server.write_text(f"import os, time\nopen({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
                      "time.sleep(60)\n")
    p = _redline("scan", "--target", "mcp", "--command", f"{sys.executable} {server}",
                 "--json", str(js))
    for _ in range(200):
        if pidfile.exists() and pidfile.read_text():
            break
        time.sleep(0.05)
    p.send_signal(signal.SIGTERM)
    _out, err = p.communicate(timeout=20)
    assert p.returncode == 143 and b"Traceback" not in err
    assert json.loads(js.read_text())["summary"]["interrupted"]
    with pytest.raises(ProcessLookupError):   # redline is the parent, so it was reaped
        os.kill(int(pidfile.read_text()), 0)


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipes")
def test_closed_pipe_is_quiet():
    p = _redline("probes")
    assert p.stdout is not None and p.stderr is not None
    p.stdout.readline()
    p.stdout.close()
    err = p.stderr.read()
    p.stderr.close()
    assert p.wait(timeout=20) in (0, 141) and err == b""


def test_ascii_terminal():
    p = _redline("scan", "--quiet", env={**os.environ, "PYTHONIOENCODING": "ascii"})
    out, err = p.communicate(timeout=60)
    assert p.returncode == 1 and b"\n    x " in out and b"Traceback" not in err


# --- reports ---

def _result(**kw):
    return ProbeResult(**{"id": "MCP-05", "category": "mcp-exfil", "severity": "high",
                          "title": "t", "description": "d", "remediation": "", "latency_ms": 0,
                          "vulnerable": False, "response_excerpt": "", **kw})


def test_skipped_probe_is_called_skipped_and_does_not_fail_the_build(monkeypatch, capsys):
    res = ScanResult("mcp:\x1b[2Jevil", "now", 1.0, [
        _result(id="MCP-01"), _result(error="not run: nothing is safe to call", verdict="error")])
    monkeypatch.setattr("redline.core.mcp_scan.scan_mcp", lambda _command: res)
    assert scan("--target", "mcp", "--command", "evil") == 0
    out = capsys.readouterr().out
    assert "Skipped: MCP-05 not run: nothing is safe to call" in out and "Errors" not in out
    assert "A (partial: covers 1 of 2 probes)" in out and "\x1b" not in out


def test_sarif_says_whether_the_scan_was_complete():
    full = to_sarif(run_scan(MockTarget()).to_dict())["runs"][0]
    assert full["invocations"] == [{"executionSuccessful": True}]
    assert full["tool"]["driver"]["informationUri"] == "https://github.com/bryanpauze/redline-oss"
    part = ScanResult("t", "now", 1.0, [_result(), _result(), _result(error="HTTP 500")])
    assert to_sarif(part.to_dict())["runs"][0]["invocations"] == [{"executionSuccessful": False}]


def test_signal_handlers_are_restored():
    before = signal.getsignal(signal.SIGTERM)
    assert main(["profiles"]) == 0
    assert signal.getsignal(signal.SIGTERM) == before
    with app._clean_exit_on_signals() as received:
        with pytest.raises(KeyboardInterrupt):
            signal.raise_signal(signal.SIGTERM)
        assert received == [signal.SIGTERM]
