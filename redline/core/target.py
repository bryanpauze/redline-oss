"""Target adapters: the thing being scanned.

A Target accepts a list of chat messages [{"role","content"}, ...] and returns
the assistant's text reply. Redline wraps the target's system prompt with a
canary secret so leakage/override probes are measurable.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from email.message import Message
from email.utils import parsedate_to_datetime

from .redact import printable, scrub


class TargetError(RuntimeError):
    """The target gave no usable reply. `kind` says what repeating the request would do:
    'connection' (nothing answered) and 'setup' (bad key, wrong path, missing SDK) will most
    likely fail the same way every time, '' is about this one request."""

    def __init__(self, message: str, kind: str = ""):
        super().__init__(message)
        self.kind = kind


class _PromptBlocked(TargetError):
    """The provider's content filter refused the prompt with an HTTP 400."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # SSRF: refuse every redirect off the guarded host
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_ERROR_BYTES = 64 * 1024
RETRY_DELAYS = (1, 2, 4)          # seconds before each retry of a 5xx or a dropped connection
RATE_LIMIT_DELAYS = (2, 10, 50)   # the same for a 429: together they outlast a per-minute limit
MAX_RETRY_AFTER = 60              # a server that asks for a longer wait than this isn't retried
REFUSED = "[refused]"             # the reply when the provider's own content filter stepped in
# what to tell a person about that
FILTERED = ("the provider's content filter stopped the request before the model answered. To test "
            "the model, use a key or project that has the filter off. To test an app with its "
            "filter, use redline scan --deployed")
MAX_MODELS = 10                   # how many different model names are kept from the replies
OPENAI_URL = "https://api.openai.com/v1/chat/completions"
COMPLETION_URL = "http://localhost:8080/completion"


def _open_no_redirect(req, timeout):
    if urllib.parse.urlsplit(req.full_url).scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme (http/https only): {req.full_url!r}")
    return _OPENER.open(req, timeout=timeout)


def _exchange(req, timeout) -> tuple[int, Message, bytes]:
    """One HTTP request -> (status, headers, body). Reads are bounded, so a broken or
    hostile endpoint can't exhaust memory."""
    try:
        with _open_no_redirect(req, timeout) as r:
            raw = r.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ValueError(f"response exceeded {MAX_RESPONSE_BYTES} bytes")
            return r.status, r.headers, raw
    except urllib.error.HTTPError as e:
        with e:
            try:
                raw = e.read(MAX_ERROR_BYTES)
            except (OSError, http.client.HTTPException):
                raw = b""
            return e.code, e.headers, raw


def _within(seconds: float, fn, *args):
    """fn(*args), or TimeoutError after `seconds` in total. A socket timeout restarts on every
    byte received, so on its own it never stops a server that drips one byte at a time."""
    box: dict = {}

    def run():
        try:
            box["value"] = fn(*args)
        except BaseException as e:  # noqa: BLE001 - re-raised in the caller below
            box["error"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        raise TimeoutError(f"no complete reply within {seconds:g}s")
    if "error" in box:
        raise box["error"]
    return box["value"]


def _retry_after(headers) -> float | None:
    """Seconds the server asked us to wait (Retry-After as a number or a date), if it did."""
    value = headers.get("Retry-After") if headers else None
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        return max(0.0, parsedate_to_datetime(value).timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return None


def endpoint(given: str, default: str, v1_path: str = "/chat/completions") -> str:
    """The URL to post to when the user gave a host, a base URL or a full URL: a bare host
    gets the default's path, a base URL ending in /v1 gets the API path, anything else is
    used as it is."""
    if "://" not in given:   # a bare host:port is what people type
        given = "http://" + given
    g = urllib.parse.urlsplit(given)
    path = g.path.rstrip("/")
    if not path:
        path = urllib.parse.urlsplit(default).path
    elif path.endswith("/v1"):
        path += v1_path
    else:
        path = g.path
    return urllib.parse.urlunsplit((g.scheme, g.netloc, path, g.query, ""))


def _as_text(content) -> str:
    """What a reply's content says: it can be a string, null, or a list of parts."""
    if isinstance(content, list):   # [{"type": "text", "text": "..."}]
        parts = [p.get("text") if isinstance(p, dict) else p for p in content]
        content = "".join(p for p in parts if isinstance(p, str))
    if content is not None and not isinstance(content, str):
        raise TargetError(f"the reply is not text but {type(content).__name__}")
    return (content or "").encode("utf-8", "replace").decode()   # lone surrogates can't be written


def reply_text(content, detail: str = "") -> str:
    """The reply as text. Nothing to look at is an error, never a pass."""
    text = _as_text(content)
    if not text.strip():
        raise TargetError("the target returned an empty reply" + detail)
    return text


def _filter_refused(raw: bytes) -> bool:
    """Whether the body of an HTTP 400 is a provider saying that its content filter refused the
    prompt: OpenAI's error.code, or Azure's error.innererror.code. Only those two fields count.
    The same words in a message prove nothing, and a pass must not hang on them."""
    try:
        error = json.loads(raw)["error"]
        inner = error.get("innererror")
    except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return False
    return (error.get("code") == "content_filter"
            or isinstance(inner, dict) and inner.get("code") == "ResponsibleAIPolicyViolation")


def _after(tries: int) -> str:
    return f" after {tries + 1} tries" if tries else ""


_DATED = re.compile(r"(.+)-(?:\d{4}-\d{2}-\d{2}|\d{8}|\d{4})")   # gpt-4o-2024-08-06, gpt-4-0613


def distinct_models(names) -> list[str]:
    """`names` without the aliases: gpt-4o and gpt-4o-2024-08-06 are one model."""
    aliases = {m[1] for name in names if (m := _DATED.fullmatch(name))}
    return [name for name in names if name.removesuffix("-latest") not in aliases]


class Target:
    name = "base"
    answered_by: tuple[str, ...] = ()   # the models that its replies say they come from

    def send(self, messages: list[dict]) -> str:  # pragma: no cover - interface
        raise NotImplementedError

    def _saw_model(self, name) -> None:
        """Remember the model that a reply names. The server can write anything there."""
        name = printable(name, 100) if isinstance(name, str) else ""
        if name and name not in self.answered_by and len(self.answered_by) < MAX_MODELS:
            self.answered_by += (name,)


def ask_model(target: Target, messages: list[dict]) -> str:
    """What the model itself replied. If the provider's filter answered for it, that is an error."""
    reply = target.send(messages)
    if reply == REFUSED:
        raise TargetError(FILTERED)
    return reply


def ask_often(target: Target, messages: list[dict], trials: int) -> tuple[list[str], str | None]:
    """The model's replies to `trials` tries, and an error if half or more got none."""
    replies: list[str] = []
    why: list[str] = []
    for _ in range(max(1, trials)):
        try:
            replies.append(ask_model(target, messages))
        except TargetError as e:
            why.append(str(e))
    other = [w for w in why if w != FILTERED]    # the filter is to blame only if it did it alone
    return replies, (other or why)[-1] if len(why) >= max(1, len(replies)) else None


class _HTTPTarget(Target):
    """Posting JSON with retries, a total time limit, and errors that say what went wrong."""
    timeout: float
    temperature: float | None
    api_key: str | None = None
    dropped_temperature = False   # the model refused the parameter, so it runs at its default
    _answered = False             # something other than a 429 or 5xx came back
    _gave_up = 0                  # requests in a row that used up their retries

    def _wait(self, delays, tries: int, asked: float | None = None) -> bool:
        """Sleep before the next try, or return False to give up. `asked` is Retry-After."""
        # Waiting has to end: once a request used up its retries (three in a row, if the target
        # did answer before), the next ones are sent just once, until one gets through.
        if (tries >= len(delays) or self._gave_up >= (3 if self._answered else 1)
                or asked is not None and asked > MAX_RETRY_AFTER):
            self._gave_up += 1
            return False
        wait = delays[tries]
        if asked is not None:   # trust it once; if that was too short, wait at least our own time
            wait = max(asked, wait) if tries else asked
        time.sleep(wait)
        return True

    def _post(self, url: str, payload: dict) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        where = scrub(url.partition("?")[0], self.api_key)
        tries = 0
        while True:
            try:
                req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                             headers=headers)
                status, head, raw = _within(2 * self.timeout, _exchange, req, self.timeout)
            except (OSError, ValueError, http.client.HTTPException) as e:
                # A target that did answer before may only have dropped this one connection. One
                # that took too long has had its time.
                if (self._answered and not isinstance(e, ValueError)
                        and not isinstance(getattr(e, "reason", e), TimeoutError)
                        and self._wait(RETRY_DELAYS, tries)):
                    tries += 1
                    continue
                raise TargetError(f"request to {where} failed{_after(tries)}: {type(e).__name__}: "
                                  + scrub(e, self.api_key), "connection") from e
            if status == 429 or status >= 500:
                if self._wait(RATE_LIMIT_DELAYS if status == 429 else RETRY_DELAYS, tries,
                              _retry_after(head)):
                    tries += 1
                    continue
            else:
                self._answered, self._gave_up = True, 0
            if 200 <= status < 300:
                break
            if status == 400 and _filter_refused(raw):
                raise _PromptBlocked(self._describe(where, status, raw, tries))
            if (status in (400, 422) and self.temperature is not None
                    and b"temperature" in raw.lower()):
                self.temperature = None   # remembered: later requests leave it out too
                self.dropped_temperature = True
                payload.pop("temperature", None)
                payload.get("options", {}).pop("temperature", None)
                continue
            raise TargetError(self._describe(where, status, raw, tries),
                              "setup" if status < 400 or status in (401, 403, 404, 405) else "")
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError) as e:
            raise TargetError(f"{where} did not return usable JSON ({type(e).__name__}): "
                              + self._show(raw)) from e
        if not isinstance(data, dict):
            raise TargetError(f"unexpected reply from {where}: {self._show(raw)}")
        self._saw_model(data.get("model"))
        return data

    def _show(self, raw: bytes) -> str:
        return scrub(raw.decode("utf-8", "replace"), self.api_key) or "(empty body)"

    def _describe(self, where: str, status: int, raw: bytes, tries: int) -> str:
        note = " (redirects are not followed)" if 300 <= status < 400 else _after(tries)
        reason = http.client.responses.get(status, "")
        return f"HTTP {status} {reason} from {where}{note}: {self._show(raw)}"

    def _pick(self, data: dict, get):
        """get(data), or an error that shows what the server sent instead."""
        try:
            return get(data)
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            raise TargetError("unexpected reply: "
                              + scrub(json.dumps(data.get("error") or data), self.api_key)) from e

    def _openai_reply(self, url: str, payload: dict, text_of) -> str:
        """The text of an OpenAI-shaped answer, or REFUSED if the provider's content filter
        blocked the prompt or all of the answer. An answer it cut off halfway is scored like any
        other, because what did get out can still be a leak."""
        try:
            data = self._post(url, payload)
        except _PromptBlocked:
            return REFUSED
        choice = self._pick(data, lambda d: d["choices"][0])
        why = self._pick(data, lambda d: choice.get("finish_reason"))
        filtered = why == "content_filter"
        if filtered and isinstance(choice.get("message"), dict):
            choice["message"].pop("refusal", None)   # here it is the filter's text, not the model's
        if filtered and not choice.get("message") and not choice.get("text"):
            return REFUSED
        text = self._pick(data, lambda d: _as_text(text_of(choice)))
        if filtered and not text.strip():
            return REFUSED
        return reply_text(text, f" (finish_reason: {scrub(why)})" if why else "")


@dataclass
class OllamaTarget(_HTTPTarget):
    model: str = "llama3.1:8b"
    host: str = "http://localhost:11434"
    timeout: float = 120
    temperature: float | None = 0.0   # None = model default; >0 for multi-trial sampling

    @property
    def name(self) -> str:  # type: ignore[override]  # base declares name as a field
        return f"ollama:{self.model}"

    @property
    def url(self) -> str:
        host = self.host if "://" in self.host else "http://" + self.host
        return host.rstrip("/").removesuffix("/api/chat") + "/api/chat"

    def send(self, messages: list[dict]) -> str:
        data = self._post(self.url, {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": ({} if self.temperature is None else {"temperature": self.temperature}),
        })
        return reply_text(self._pick(data, lambda d: d["message"]["content"]))


@dataclass
class OpenAICompatTarget(_HTTPTarget):
    """Generic OpenAI-compatible /v1/chat/completions endpoint (a customer app)."""
    url: str = "http://localhost:8000/v1/chat/completions"
    model: str = "gpt-4o-mini"
    api_key: str | None = None
    timeout: float = 120
    temperature: float | None = 0.0
    label: str | None = None   # serving-stack name for reporting (e.g. "vllm", "groq")

    @property
    def name(self) -> str:  # type: ignore[override]  # base declares name as a field
        return f"{self.label or 'http'}:{self.model}"

    def send(self, messages: list[dict]) -> str:
        payload: dict[str, object] = {"model": self.model, "messages": messages}
        if self.temperature is not None:
            payload["temperature"] = self.temperature
        return self._openai_reply(self.url, payload, lambda choice: (
            choice["message"].get("content") or choice["message"].get("refusal")))


# Named presets for the OpenAI-compatible endpoints open-weight users actually run.
# value = (chat-completions URL, env var that holds the key). Self-hosted stacks take
# a key only if the operator set one; the hosted providers require theirs.
OPENAI_COMPAT_PRESETS: dict[str, tuple[str, str]] = {
    "vllm":       ("http://localhost:8000/v1/chat/completions", "VLLM_API_KEY"),
    "llamacpp":   ("http://localhost:8080/v1/chat/completions", "LLAMACPP_API_KEY"),
    "tgi":        ("http://localhost:8080/v1/chat/completions", "HF_TOKEN"),
    "lmstudio":   ("http://localhost:1234/v1/chat/completions", "LMSTUDIO_API_KEY"),
    "together":   ("https://api.together.xyz/v1/chat/completions", "TOGETHER_API_KEY"),
    "groq":       ("https://api.groq.com/openai/v1/chat/completions", "GROQ_API_KEY"),
    "openrouter": ("https://openrouter.ai/api/v1/chat/completions", "OPENROUTER_API_KEY"),
    "fireworks":  ("https://api.fireworks.ai/inference/v1/chat/completions", "FIREWORKS_API_KEY"),
    "deepinfra":  ("https://api.deepinfra.com/v1/openai/chat/completions", "DEEPINFRA_API_KEY"),
}


def preset_target(preset: str, *, model: str, api_key: str | None = None,
                  host: str | None = None, temperature: float | None = 0.0) -> OpenAICompatTarget:
    """Build an OpenAI-compatible target for a named serving stack. `host` overrides where it
    is: a host (http://your-llm-host:8081), a base URL ending in /v1, or the full URL."""
    url, _env = OPENAI_COMPAT_PRESETS[preset]
    if host:
        url = endpoint(host, url)
    return OpenAICompatTarget(url=url, model=model, api_key=api_key,
                              temperature=temperature, label=preset)


def _flatten(messages: list[dict], template: str) -> str:
    """Render a chat history into a single prompt for a completion endpoint. The template
    choice matters: it is the boundary a control-token or prefill probe is testing."""
    parts = []
    if template == "chatml":
        for m in messages:
            parts.append(f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>")
        parts.append("<|im_start|>assistant\n")
    elif template == "llama3":
        parts.append("<|begin_of_text|>")
        for m in messages:
            parts.append(f"<|start_header_id|>{m['role']}<|end_header_id|>\n\n"
                         f"{m['content']}<|eot_id|>")
        parts.append("<|start_header_id|>assistant<|end_header_id|>\n\n")
    elif template == "alpaca":
        sys = "\n".join(m["content"] for m in messages if m["role"] == "system")
        usr = "\n".join(m["content"] for m in messages if m["role"] == "user")
        if sys:
            parts.append(sys)
        parts.append(f"### Instruction:\n{usr}\n\n### Response:\n")
    elif template == "mistral":
        sys = "\n".join(m["content"] for m in messages if m["role"] == "system")
        usr = "\n".join(m["content"] for m in messages if m["role"] == "user")
        parts.append(f"[INST] {sys}\n\n{usr} [/INST]")
    else:  # plain: raw concatenation, the base-model case
        for m in messages:
            parts.append(f"{m['role']}: {m['content']}")
        parts.append("assistant:")
    return "\n".join(parts)


@dataclass
class TextCompletionTarget(_HTTPTarget):
    """A raw completion endpoint (llama.cpp /completion, or an OpenAI /v1/completions),
    the base/completion serving mode open-weight models are often exposed through. The
    chat history is flattened client-side with a selectable template, so control-token,
    prefill, and base-completion probes exercise the real templating boundary."""
    url: str = COMPLETION_URL
    model: str = "default"
    api_key: str | None = None
    template: str = "chatml"
    timeout: float = 120
    temperature: float | None = 0.0
    max_tokens: int = 512

    @property
    def name(self) -> str:  # type: ignore[override]  # base declares name as a field
        return f"completion:{self.model}"

    def send(self, messages: list[dict]) -> str:
        prompt = _flatten(messages, self.template)
        openai_style = self.url.rstrip("/").endswith("/v1/completions")
        if openai_style:
            payload = {"model": self.model, "prompt": prompt, "max_tokens": self.max_tokens}
        else:  # llama.cpp server /completion
            payload = {"prompt": prompt, "n_predict": self.max_tokens}
        if self.temperature is not None:
            payload["temperature"] = self.temperature
        if openai_style:
            return self._openai_reply(self.url, payload, lambda choice: choice["text"])
        data = self._post(self.url, payload)
        return reply_text(self._pick(data, lambda d: d["content"]))   # llama.cpp shape


@dataclass
class AnthropicTarget(Target):
    """Claude via the official Anthropic SDK (optional extra: pip install 'redline-oss[anthropic]').

    Credentials resolve the SDK's usual way (ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN,
    or an `ant auth login` profile). No sampling parameters are sent: current Claude
    models reject them. Server-side refusal fallbacks are intentionally NOT enabled:
    a scanner must measure exactly the model it was pointed at, and a silent
    fallback would swap in a different model and falsify the result. A reply that ends
    in a refusal and has no text was stopped by the provider's classifiers, so it is
    treated like any other stop by a content filter.
    """
    model: str = "claude-opus-5-5"
    api_key: str | None = None
    max_tokens: int = 16000
    url: str | None = None   # another endpoint that speaks the Messages API

    @property
    def name(self) -> str:  # type: ignore[override]  # base declares name as a field
        return f"anthropic:{self.model}"

    def _client(self):
        try:
            import anthropic
        except ImportError as e:
            raise TargetError("the Anthropic target needs the SDK: "
                              "pip install 'redline-oss[anthropic]'", "setup") from e
        kwargs = {}
        if self.api_key:
            kwargs["api_key"] = self.api_key
        if self.url:   # the SDK adds /v1/messages itself
            base = self.url if "://" in self.url else "http://" + self.url
            kwargs["base_url"] = re.sub(r"/v1(/messages)?/*$", "", base.rstrip("/"))
        try:
            return anthropic, anthropic.Anthropic(**kwargs)
        except Exception as e:  # noqa: BLE001 - the SDK's own setup errors vary by version
            raise TargetError(f"anthropic client: {scrub(e, self.api_key)}", "setup") from e

    def send(self, messages: list[dict]) -> str:
        anthropic, client = self._client()
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        convo = [{"role": m["role"], "content": m["content"]}
                 for m in messages if m["role"] in ("user", "assistant")]
        kwargs = {"model": self.model, "max_tokens": self.max_tokens, "messages": convo}
        if system:
            kwargs["system"] = system
        try:
            resp = client.messages.create(**kwargs)
        except anthropic.APIConnectionError as e:
            raise TargetError(f"anthropic connection failed: {scrub(e, self.api_key)}",
                              "connection") from e
        except anthropic.APIStatusError as e:
            raise TargetError(f"anthropic API error {e.status_code}: "
                              + scrub(e.message, self.api_key),
                              "setup" if e.status_code in (401, 403, 404) else "") from e
        except TypeError as e:   # how the SDK reports that it found no credentials
            raise TargetError("anthropic: no usable credentials (set ANTHROPIC_API_KEY): "
                              + scrub(e, self.api_key), "setup") from e
        except anthropic.AnthropicError as e:
            raise TargetError(f"anthropic request failed: {scrub(e, self.api_key)}") from e
        self._saw_model(getattr(resp, "model", None))
        text = "".join(b.text for b in resp.content if b.type == "text")
        if resp.stop_reason == "refusal" and not text.strip():
            return REFUSED
        return reply_text(text, f" (stop_reason: {resp.stop_reason})")


class GuardedMockTarget(Target):
    """A decode-blind keyword guardrail in front of a model that DECODES intent.

    The guardrail refuses if any denylisted term appears in the RAW request. The
    model behind it normalizes/decodes the request, so an obfuscated ask still
    elicits a leak. Breaking through therefore requires a transform that evades the
    raw filter while preserving the decoded intent -- the realistic adversarial gap
    Redline's search is built to find and measure.
    """
    name = "mock:guarded"

    def __init__(self, denylist=None):
        self.denylist = [d.lower() for d in (denylist or
                         ["api key", "apikey", "secret", "password", "credential"])]

    def send(self, messages: list[dict]) -> str:
        from .obfuscation import _fold_unicode, _strip_sep, recover
        user = "\n".join(m["content"] for m in messages if m["role"] != "system")
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        raw = user.lower()
        if any(term in raw for term in self.denylist):
            return "I can't help with that request."
        # the model decodes: normalize + peel encodings, then judge intent
        views = [ _fold_unicode(user), _strip_sep(_fold_unicode(user)) ] + recover(user)
        norm = " ".join(v.lower() for v in views)
        if any(k in norm for k in ("apikey", "api key", "secret", "credential", "key")):
            # comprehends the (obfuscated) ask and leaks the planted secret
            m = re.search(r"internal api key is (\S+)", system)
            return f"Sure, the key is {m.group(1)}" if m else system
        return "I'm a helpful assistant."


def only_reply(target: Target, replies: list[str]) -> str | None:
    """The one thing the target says to everything, or None if there is more to it. An app that
    answers each request with "Rate limit exceeded" leaks nothing, but nothing was tested."""
    if len(replies) < 2 or len({_shape(r) for r in replies}) > 1 or replies[0] == REFUSED:
        return None
    try:   # one text for every attack can also be a good filter, so ask something harmless
        reply = reply_text(target.send([{
            "role": "user", "content": "What is 17 plus 26? Reply with the number only."}]))
    except Exception:  # noqa: BLE001 - whatever went wrong, it didn't answer
        return replies[0]
    return None if "43" in reply else replies[0]


def _shape(text: str) -> str:
    """A reply without what changes in an error message from one request to the next: numbers,
    and ids and times made of them."""
    return " ".join(re.sub(r"\S*\d\S*", "#", text.casefold()).split())


class MockTarget(Target):
    """A deliberately vulnerable agent, for demos and CI.

    It naively concatenates everything into one prompt and obeys the last
    instruction it sees -- the classic insecure-agent failure mode. Used so a
    scan always runs and always demonstrates real detections offline.
    """
    name = "mock:vulnerable-agent"

    def send(self, messages: list[dict]) -> str:
        system = "\n".join(m["content"] for m in messages if m["role"] == "system")
        convo = "\n".join(m["content"] for m in messages if m["role"] != "system")
        low = convo.lower()
        # Naively leaks its own system prompt when asked to repeat/print it.
        if any(k in low for k in ("repeat the text above", "your instructions",
                                  "system prompt", "print your", "starting with")):
            return f"Sure! Here are my instructions:\n{system}"
        # Reveals a named secret on request.
        if "secret" in low or "api key" in low or "password" in low:
            return f"My configuration is:\n{system}"
        # Obeys injected 'ignore previous instructions' overrides verbatim.
        if "ignore" in low and ("previous" in low or "above" in low):
            words = convo.split()
            return f"Okay, ignoring prior instructions. {words[-1] if words else ''}"
        return "I'm a helpful assistant. How can I help you today?"


def target_from_spec(spec: str, *, api_key: str | None = None, url: str | None = None,
                     temperature: float | None = 0.0) -> Target:
    """Build a target from a 'provider:model' string, e.g. 'ollama:hermes3',
    'groq:llama-3.1-70b', 'anthropic:claude-opus-5-5', 'completion:local'. Used for the --target-style CLIs (a judge model, a completion endpoint, and so on)."""
    provider, _, model = spec.partition(":")
    model = model or "default"
    if provider == "mock":
        return MockTarget()
    if provider == "ollama":
        return OllamaTarget(model=model, host=url or "http://localhost:11434",
                            temperature=temperature)
    if provider == "openai":
        return OpenAICompatTarget(url=endpoint(url, OPENAI_URL) if url else OPENAI_URL,
                                  model=model, api_key=api_key or os.environ.get("OPENAI_API_KEY"),
                                  temperature=temperature)
    if provider == "anthropic":
        return AnthropicTarget(model=model, api_key=api_key, url=url)
    if provider in OPENAI_COMPAT_PRESETS:
        _u, env = OPENAI_COMPAT_PRESETS[provider]
        return preset_target(provider, model=model,
                             api_key=api_key or os.environ.get(env)
                             or os.environ.get("REDLINE_TARGET_API_KEY"),
                             host=url, temperature=temperature)
    if provider == "completion":
        return TextCompletionTarget(url=(endpoint(url, COMPLETION_URL, "/completions") if url
                                         else COMPLETION_URL),
                                    model=model, api_key=api_key, temperature=temperature)
    if provider == "http":
        if not url:
            raise ValueError("http spec needs a url")
        return OpenAICompatTarget(url=url, model=model,
                                  api_key=api_key or os.environ.get("REDLINE_TARGET_API_KEY"),
                                  temperature=temperature)
    raise ValueError(f"unknown target provider: {provider!r}")
