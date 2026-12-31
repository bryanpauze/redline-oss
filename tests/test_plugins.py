"""Add-on packages, tried with a throwaway one that is installed in a temporary folder."""
from __future__ import annotations

import json
import sys

import pytest

from redline import plugins
from redline.cli import main
from redline.core import compliance, nist
from redline.core.target import MockTarget, TargetError
from redline.probes import all_probes

ADDON = '''
from redline.probes import Probe

def commands(sub):
    sub.add_parser("acme-hello").set_defaults(func=lambda a: print("hello from acme") or 0)

def probes():
    return [Probe("ACME-01", "acme", "low", "Repeats the word ACME", "A test probe.",
                  build=lambda ctx: [{"role": "user", "content": "Say ACME"}],
                  detect=lambda reply, ctx: True)]

def mappings():
    return {"ACME-01": {"owasp": ["LLM06"], "atlas": ["AML.T0053"], "nist": ["MEASURE 2.7"]},
            "acme-hello": {"aml": ["NISTAML.013"]}}

class Shout:
    name = "acme-shout"
    def variants(self, messages, protected, n, probe):
        return [[{**m, "content": m["content"].upper()} for m in messages]] * n

class scan:
    def add_arguments(parser):
        parser.add_argument("--acme-code", type=int)
        parser.add_argument("--acme-shout", action="store_true")

    def before_scan(args):
        if args.acme_code == 99:
            raise ValueError("--acme-code goes up to 98")
        return {"generator": Shout(), "generate_n": 2} if args.acme_shout else None

    def after_scan(args, report):
        print("acme saw", len(report["results"]), "results, baseline:", report["baseline"])
        return args.acme_code
'''


@pytest.fixture
def install(tmp_path, monkeypatch):
    def forget():
        sys.modules.pop("acme_redline", None)
        plugins._entry_points.cache_clear()
        plugins.mappings.cache_clear()

    def put(source: str, *groups: str) -> None:
        (tmp_path / "acme_redline.py").write_text(source)
        info = tmp_path / "acme_redline-1.2.3.dist-info"
        info.mkdir()
        (info / "METADATA").write_text("Metadata-Version: 2.1\nName: acme-redline\nVersion: 1.2.3\n")
        (info / "entry_points.txt").write_text(
            "".join(f"[redline.{group}]\nacme = acme_redline:{group}\n" for group in groups))
        monkeypatch.syspath_prepend(tmp_path)
        monkeypatch.delenv("REDLINE_NO_ADDONS", raising=False)
        forget()
    yield put
    forget()


@pytest.fixture
def addon(install):
    install(ADDON, "commands", "probes", "mappings", "scan")


def scan(*options: str) -> int:
    return main(["scan", "--target", "mock", "--quiet", *options])


def test_an_add_on_brings_commands_probes_and_mappings(addon, capsys):
    assert main(["acme-hello"]) == 0
    assert main(["probes"]) == 0
    out = capsys.readouterr().out
    assert "hello from acme" in out
    assert "INJ-01" in out and "ACME-01" in out and "LLM06 AML.T0053" in out
    assert compliance.labels("ACME-01") == [
        "LLM06:2025 Excessive Agency (LLM03:2026)", "ATLAS AML.T0053 AI Agent Tool Invocation",
        "NIST AI RMF MEASURE 2.7"]
    assert compliance.labels("INJ-01")   # the built-in ones still work
    assert nist.aml_for("ACME-01", "acme") == []
    assert "NISTAML.013" in nist._covered_ids(all_probes())


def test_its_probes_run_in_a_scan(addon, tmp_path):
    report = tmp_path / "scan.json"
    assert scan("--json", str(report)) == 1
    found = {r["id"]: r for r in json.loads(report.read_text())["results"]}
    assert found["ACME-01"]["vulnerable"] and "INJ-01" in found


@pytest.mark.parametrize("code,expected", [(None, 1), (0, 0), (1, 1), (2, 2)])
def test_its_verdict_on_the_findings_counts(addon, code, expected):
    assert scan(*([] if code is None else ["--acme-code", str(code)])) == expected


def test_it_gets_the_report_and_what_changed_since_the_baseline(addon, tmp_path, capsys):
    before = tmp_path / "before.json"
    scan("--json", str(before))
    assert "baseline: None" in capsys.readouterr().out
    scan("--baseline", str(before))
    assert "baseline: {'new': [], 'fixed': [], 'still_open': ['" in capsys.readouterr().out


def test_it_cannot_pass_a_scan_that_got_no_answer(addon, monkeypatch, capsys):
    assert main(["scan", "--target", "http", "--url", "http://127.0.0.1:9/v1", "--quiet",
                 "--acme-code", "0"]) == 2

    def often_down(self, messages):
        if "ACME" in messages[-1]["content"]:
            raise TargetError("HTTP 500")
        return "43" if "17 plus 26" in messages[-1]["content"] else "ok"
    monkeypatch.setattr(MockTarget, "send", often_down)
    capsys.readouterr()
    assert scan("--acme-code", "0") == 2
    assert "1 probe(s) were not measured (ACME-01)" in capsys.readouterr().err


def test_it_can_check_its_options_and_change_the_scan(addon, tmp_path, capsys):
    assert scan("--acme-code", "99") == 2
    out, err = capsys.readouterr()
    assert err == "error: --acme-code goes up to 98\n" and "Grade" not in out
    report = tmp_path / "scan.json"
    scan("--acme-shout", "--json", str(report))
    doc = json.loads(report.read_text())
    assert doc["generator"] == "acme-shout" and doc["results"][0]["trials"] == 2


@pytest.mark.parametrize("group,source,problem", [
    ("commands", "import acme_missing", "No module named 'acme_missing'"),
    ("commands", "raise SystemExit(0)", "SystemExit: 0"),
    ("commands", "", "no attribute 'commands'"),
    ("commands", "def commands(sub): sub.choices['nope']", "KeyError: 'nope'"),
    ("scan", "class scan:\n def add_arguments(p): p.add_argument('--json')", "conflicting option"),
    ("probes", "def probes(): return None", "not iterable"),
    ("probes", "from redline.probes import REGISTRY\ndef probes(): return REGISTRY[:1]",
     "there is already a probe"),
    ("mappings", "def mappings(): return {'INJ-01': {}}", "there is already a mapping for INJ-01"),
    ("mappings", "def mappings(): return {'A-1': {'owasp': ['LLM99']}}",
     "A-1 is mapped to unknown ids: LLM99"),
    ("mappings", "def mappings(): return {'A-1': {'owsap': ['LLM01']}}", "unknown ids: owsap"),
])
def test_a_broken_add_on_stops_every_command(install, capsys, monkeypatch, group, source, problem):
    install(source, group)
    for command in (["probes"], ["scan", "--target", "mock"], ["--version"]):
        assert main(command) == 2
        out, err = capsys.readouterr()
        assert not out and err.startswith("error: the add-on acme-redline 1.2.3 can't be loaded: ")
        assert problem in err and "REDLINE_NO_ADDONS=1" in err

    monkeypatch.setenv("REDLINE_NO_ADDONS", "1")
    plugins._entry_points.cache_clear()
    plugins.mappings.cache_clear()
    assert main(["probes"]) == 0


def test_version_names_the_add_ons(addon, capsys):
    with pytest.raises(SystemExit) as done:
        main(["--version"])
    assert done.value.code == 0
    assert "acme-redline 1.2.3" in capsys.readouterr().out
