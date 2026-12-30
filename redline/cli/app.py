"""Redline (Open Source): scan LLMs, agents, and MCP servers for injection, jailbreak,
and leakage flaws. The community scanner. The autonomous agent team, adaptive robustness
certification, governance, and the hosted platform are in Redline Enterprise."""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import sys
import threading
import traceback

from .commands import REGISTRARS
from .shared import CLIError, plain


def _describe(e: Exception) -> str:
    """One line on what went wrong, for a person."""
    from ..core.mcp_client import MCPError
    from ..core.target import TargetError
    if isinstance(e, OSError) and e.strerror and e.filename is not None:
        return f"{e.filename}: {e.strerror}"
    if isinstance(e, json.JSONDecodeError):
        return f"not valid JSON: {e}"
    if isinstance(e, (CLIError, TargetError, MCPError, OSError, ValueError)):
        return str(e) or type(e).__name__
    return (f"unexpected {type(e).__name__}: {e} "
            "(please report this; REDLINE_DEBUG=1 shows the traceback)")


def _complain(message: str) -> None:
    """Print the error line. The exit code has to be right even if nobody can read stderr."""
    with contextlib.suppress(OSError, ValueError):
        print(f"error: {message}", file=sys.stderr)


@contextlib.contextmanager
def _clean_exit_on_signals():
    """Turn SIGTERM (what a cancelled CI job gets) and SIGHUP into the Ctrl-C path, so MCP
    servers are stopped and partial results written. Yields the list of signals received."""
    received: list[int] = []

    def handler(signum, _frame):
        signal.signal(signum, signal.SIG_IGN)   # a second one must not interrupt the cleanup
        received.append(signum)
        raise KeyboardInterrupt

    previous = {}
    if threading.current_thread() is threading.main_thread():
        for name in ("SIGTERM", "SIGHUP"):
            signum = getattr(signal, name, None)
            if signum is not None and signal.getsignal(signum) == signal.SIG_DFL:
                previous[signum] = signal.signal(signum, handler)
    try:
        yield received
    finally:
        for signum, old in previous.items():
            signal.signal(signum, old)


def _run(argv) -> int:
    """Parse and dispatch. Exit 1 only ever means findings: every failure is a 2."""
    from .. import __version__, plugins
    addons = ", ".join(plugins.installed())
    ap = argparse.ArgumentParser(prog="redline", description=__doc__)
    ap.add_argument("--version", action="version", version=f"redline {__version__}"
                    + (f" (add-ons: {addons})" if addons else ""))
    sub = ap.add_subparsers(dest="cmd", required=True)
    try:
        for register in REGISTRARS:
            register(sub)
        a = ap.parse_args(argv)
        code = a.func(a)
        if sys.stdout:
            sys.stdout.flush()   # so that a closed pipe shows up here, not at interpreter exit
        return code
    except BrokenPipeError:   # `redline probes | head`
        with contextlib.suppress(OSError, ValueError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141   # 128 + SIGPIPE, like any other tool
    except SystemExit as e:
        if not isinstance(e.code, str):
            raise
        message = e.code.removeprefix("error: ")   # sys.exit("message") would exit 1
    except Exception as e:  # noqa: BLE001 - a crash must not exit 1, which means findings
        if os.environ.get("REDLINE_DEBUG"):
            with contextlib.suppress(OSError, ValueError):
                traceback.print_exc()
        message = _describe(e)
    _complain(plain(message, 1000))
    return 2


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):   # never crash on a terminal's encoding
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    with _clean_exit_on_signals() as received:
        try:
            code = _run(argv)
        except KeyboardInterrupt:
            _complain("interrupted")
            code = 130
        return 128 + received[0] if received else code
