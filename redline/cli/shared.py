"""Shared CLI helpers: target construction, the common argument group, and small
I/O utilities. Used by more than one command module; nothing here prints a summary
or decides an exit code -- that belongs to the individual commands."""
from __future__ import annotations

import argparse
import json
import os
import sys

from ..core.redact import printable
from ..core.target import (
    COMPLETION_URL,
    OPENAI_URL,
    AnthropicTarget,
    MockTarget,
    OllamaTarget,
    OpenAICompatTarget,
    endpoint,
)

OLLAMA_HOST = "http://localhost:11434"
OPEN_WEIGHT_TARGETS = ["vllm", "llamacpp", "tgi", "lmstudio", "together", "groq",
                       "openrouter", "fireworks", "deepinfra", "completion"]
TARGET_CHOICES = ["mock", "guarded", "ollama", "openai", "anthropic", "http",
                  "mcp", *OPEN_WEIGHT_TARGETS]
TEMPLATE_CHOICES = ["chatml", "llama3", "alpaca", "mistral", "plain"]


class CLIError(Exception):
    """A mistake in how redline was called: app.main() prints it and exits 2."""


def plain(text, limit: int = 160) -> str:
    """Text from a server or a repository, for the terminal: one line, no control characters."""
    return printable(text, limit)


def glyph(fancy: str, fallback: str) -> str:
    """`fancy` if stdout can print it, else `fallback`."""
    try:
        fancy.encode(getattr(sys.stdout, "encoding", None) or "utf-8")
        return fancy
    except (UnicodeEncodeError, LookupError):
        return fallback


def temperature(a):
    if a.temperature is not None:
        return a.temperature
    return 0.0 if a.trials <= 1 else 0.7


def build_target(a):
    t = temperature(a)
    where = a.url or a.host
    if where and a.target in ("mock", "guarded"):
        raise CLIError(f"--url/--host has no effect with --target {a.target}; "
                       "name the kind of target to scan (e.g. --target http)")
    if a.target == "mock":
        return MockTarget()
    if a.target == "guarded":
        from ..core.target import GuardedMockTarget
        return GuardedMockTarget()
    if a.target == "ollama":
        return OllamaTarget(model=a.model or "llama3.1:8b", host=where or OLLAMA_HOST,
                            temperature=t)
    if a.target == "openai":
        return OpenAICompatTarget(url=endpoint(where, OPENAI_URL) if where else OPENAI_URL,
                                  model=a.model or "gpt-4o-mini",
                                  api_key=a.api_key or os.environ.get("OPENAI_API_KEY"),
                                  temperature=t)
    if a.target == "anthropic":
        return AnthropicTarget(model=a.model or "claude-opus-5-5", api_key=a.api_key, url=where)
    if a.target == "http":
        if not a.url:
            raise CLIError("--url is required for --target http")
        return OpenAICompatTarget(url=a.url, model=a.model or "default",
                                  api_key=a.api_key or os.environ.get("REDLINE_TARGET_API_KEY"),
                                  temperature=t)
    from ..core.target import OPENAI_COMPAT_PRESETS
    if a.target in OPENAI_COMPAT_PRESETS:
        from ..core.target import preset_target
        _u, env = OPENAI_COMPAT_PRESETS[a.target]
        key = a.api_key or os.environ.get(env) or os.environ.get("REDLINE_TARGET_API_KEY")
        return preset_target(a.target, model=a.model or "default", api_key=key,
                             host=where, temperature=t)
    if a.target == "completion":
        from ..core.target import TextCompletionTarget
        return TextCompletionTarget(url=(endpoint(where, COMPLETION_URL, "/completions")
                                         if where else COMPLETION_URL),
                                    model=a.model or "default",
                                    api_key=a.api_key or os.environ.get("REDLINE_TARGET_API_KEY"),
                                    template=getattr(a, "template", "chatml"), temperature=t)
    raise CLIError(f"--target {a.target} is not supported by `redline {a.cmd}`")


def progress(i, n, p):
    print(f"  [{i}/{n}] {p.id} {p.title}...", file=sys.stderr)


def write_text(path, text: str) -> None:
    """Write an output file, creating its parent directory (reports/x.html just works)."""
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    # "replace": a model's reply can hold a lone surrogate, which UTF-8 can't encode
    with open(path, "w", encoding="utf-8", errors="replace") as f:
        f.write(text)


def write_json(path, obj) -> None:
    write_text(path, json.dumps(obj, indent=2))


def add_target_args(s: argparse.ArgumentParser) -> None:
    """The common --target/--model/... block shared by scan, covert, fingerprint."""
    s.add_argument("--target", default="mock", choices=TARGET_CHOICES)
    s.add_argument("--model", default=None)
    s.add_argument("--host", default=None,
                   help="where the target runs, e.g. http://gpu-box:8000 "
                        f"(ollama default: {OLLAMA_HOST})")
    s.add_argument("--url", default=None,
                   help="full endpoint URL; for a named target it replaces the built-in one")
    s.add_argument("--template", default="chatml", choices=TEMPLATE_CHOICES)
    s.add_argument("--api-key", default=None)
    s.add_argument("--temperature", type=float, default=None)
    s.add_argument("--command", default=None, help="launch command for --target mcp")
