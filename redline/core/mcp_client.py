"""Minimal, dependency-free MCP clients: stdio and Streamable HTTP.

Both speak JSON-RPC 2.0 and expose the same surface (start / initialize / list_tools /
pages / call_tool / get_prompt / close / result_text). MCPClient spawns a local server
and talks newline-delimited JSON over its stdin/stdout. MCPHTTPClient POSTs to a
Streamable-HTTP endpoint and reads either a JSON body or a text/event-stream (SSE)
reply, so hosted scanning can reach a remote MCP server with no local process.

MCP up to 2025-11-25 opens with a handshake. MCP 2026-07-28 has none: every request
says which version it speaks and who is asking. We try the handshake first. A server that turns
it down is asked the new way, and so is one that takes it: a server may speak both and show
each kind of client its own tools.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import select
import shlex
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator

from .. import __version__

PROTOCOL_VERSION = "2025-11-25"       # offered in the handshake; servers answer with their own
STATELESS_VERSION = "2026-07-28"
NEWER_TIMEOUT = 10.0                  # for a server that took the handshake to answer without one
META = "io.modelcontextprotocol/"     # the prefix of MCP's own keys in `_meta`
CLIENT_INFO = {"name": "redline", "version": __version__}
MAX_LINE_BYTES = 8 * 1024 * 1024      # one JSON-RPC message
MAX_PAGES = 200                       # pages of one list before we call the server hostile
MAX_STREAM_BYTES = 32 * 1024 * 1024   # everything read for one SSE response
NO_METHOD = -32601                    # JSON-RPC's code for "I don't know that method"
LISTS = {"tools/list": "tools", "prompts/list": "prompts", "resources/list": "resources",
         "resources/templates/list": "resourceTemplates"}   # and the key each one answers with


class MCPError(RuntimeError):
    code: object = None    # JSON-RPC's number for the error, if the server sent one


class MCPRefused(MCPError):
    """The server answered, and its answer was an error."""

    def __init__(self, message: str, error=None):
        super().__init__(message)
        if isinstance(error, dict):
            self.code = error.get("code")


# The server under test is untrusted: every field it returns is type-checked here, so a
# malformed or hostile reply becomes an MCPError (or is dropped), never a scanner crash.

def _parse(data: str | bytes, skip_noise: bool = False):
    """json.loads, with everything it can throw on hostile input as an MCPError: bad
    JSON, nesting too deep to read, integers too long to convert. With skip_noise, text
    that isn't JSON at all (a log line on stdout) is None."""
    try:
        return json.loads(data)
    except (ValueError, RecursionError) as e:
        if skip_noise and isinstance(e, json.JSONDecodeError):
            return None
        raise MCPError(f"unreadable JSON from the MCP server: {type(e).__name__}") from e


def _error_text(err) -> str:
    try:
        if not isinstance(err, dict):
            return str(err)
        data = err.get("data")
        versions = data.get("supported") if isinstance(data, dict) else None
        return str(err.get("message", err)) + (
            f" (it supports {', '.join(map(str, versions[:10]))})"
            if isinstance(versions, list) else "")
    except RecursionError:
        return "error too deeply nested to show"


def _is_reply(msg, rid) -> bool:
    """A server's own request (a ping, say) can carry the id we are waiting for. Anything
    with a "method" is a request or a notification, never a reply."""
    return isinstance(msg, dict) and "method" not in msg and msg.get("id") == rid


def _answer(msg) -> dict | None:
    """What to send back when the server asks us something: a ping gets its empty result,
    anything else "not supported", so a waiting server carries on. None if no answer is due."""
    rid = msg.get("id") if isinstance(msg, dict) and "method" in msg else None
    if not isinstance(rid, (int, str)) or len(str(rid)[:101]) > 100:
        return None
    if msg["method"] == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    return {"jsonrpc": "2.0", "id": rid,
            "error": {"code": -32601, "message": "not supported by this client"}}


def _result_of(msg, method: str) -> dict:
    if "error" in msg:
        raise MCPRefused(f"{method}: {_error_text(msg['error'])}", msg["error"])
    res = msg.get("result", {})
    if res is None:
        return {}
    if not isinstance(res, dict):
        raise MCPError(f"{method}: result is not an object")
    return res


def _finished(res: dict, method: str) -> dict:
    """Since 2026-07-28 a result says whether it is one, or a question to the user first."""
    kind = res.get("resultType", "complete")
    if kind == "input_required":
        raise MCPError(f"{method}: the server asks for input from a person before it answers")
    if kind != "complete":
        raise MCPError(f"{method}: the server sent a kind of result this client doesn't know")
    return res


_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_TEXT = re.compile(r"[!-~](?:[\t -~]*[!-~])?|")


def _header_value(value: str | int) -> str:
    """The value as MCP puts it in a header: as it is, or in Base64 when a header can't hold it."""
    text = str(value).lower() if isinstance(value, bool) else str(value)
    if _HEADER_TEXT.fullmatch(text) and not (text.startswith("=?base64?") and text.endswith("?=")):
        return text
    return f"=?base64?{base64.b64encode(text.encode()).decode()}?="


def _header_marks(schema, path: tuple[str, ...] | None = ()) -> Iterator[tuple]:
    """Every `x-mcp-header` in a tool's schema: (path of the argument, header name, type). The
    path is None where the specification doesn't allow a mark, such as in a list."""
    if isinstance(schema, list):
        for item in schema:
            yield from _header_marks(item, None)
    if not isinstance(schema, dict):
        return
    if "x-mcp-header" in schema:
        yield path or None, schema["x-mcp-header"], schema.get("type")
    for key, sub in schema.items():
        if key == "properties" and isinstance(sub, dict):
            for name, prop in sub.items():
                yield from _header_marks(prop, None if path is None else (*path, name))
        elif key not in ("default", "const", "enum", "examples"):    # these hold values
            yield from _header_marks(sub, None)


def _param_headers(schema, arguments: dict) -> dict[str, str]:
    """A tool can want some of its arguments repeated in headers. If it asks for that in a way
    the specification forbids, clients must leave the tool alone, and so do we."""
    try:
        marks = list(_header_marks(schema))
    except RecursionError:
        raise MCPError("the tool's input schema is nested too deeply") from None
    out: dict[str, str] = {}
    seen = set()
    for path, name, kind in marks:
        kinds = [k for k in (kind if isinstance(kind, list) else [kind]) if k != "null"]
        if (path is None or not isinstance(name, str) or not _HEADER_NAME.fullmatch(name)
                or name.lower() in seen or not kinds
                or any(k not in ("string", "integer", "boolean") for k in kinds)):
            raise MCPError("the tool's `x-mcp-header` is not valid, so MCP clients don't call it")
        seen.add(name.lower())
        value: object = arguments
        for key in path:
            value = value.get(key) if isinstance(value, dict) else None
        if isinstance(value, (str, int)):
            out[f"Mcp-Param-{name}"] = _header_value(value)
    return out


def _server_info(info) -> dict:
    if not isinstance(info, dict):
        return {}
    name = info.get("name")
    return {**info, "name": name if isinstance(name, str) else ""}


def _pages(fetch, method: str) -> Iterator[tuple[list[dict], int]]:
    """Each page of one of the LISTS, with how many entries were too malformed to keep."""
    cursor = None
    seen = set()
    for _ in range(MAX_PAGES):
        res = fetch(method, {"cursor": cursor} if cursor else {}) or {}
        yield _sanitize(res, method)
        cursor = res.get("nextCursor")
        if not isinstance(cursor, str) or not cursor:
            return
        if cursor in seen:
            raise MCPError(f"{method}: the server repeats the same page")
        seen.add(cursor)
    raise MCPError(f"{method}: more than {MAX_PAGES} pages")


def _sanitize(res: dict, method: str) -> tuple[list[dict], int]:
    """Keep only well-formed entries, with every field the scanner reads coerced
    to the type it expects. Also returns how many entries were dropped. A reply with no
    list in it is an error, not a server without tools."""
    raw = res.get(LISTS[method])
    if not isinstance(raw, list):
        raise MCPError(f"{method}: the reply has no list of {LISTS[method]}")
    out = []
    skipped = 0
    for t in raw:
        if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not t["name"]:
            skipped += 1
            continue
        desc = t.get("description")
        schema = t.get("inputSchema")
        ann = t.get("annotations")
        out.append({**t, "description": desc if isinstance(desc, str) else "",
                    "inputSchema": schema if isinstance(schema, dict) else {},
                    "annotations": ann if isinstance(ann, dict) else {}})
    return out, skipped


class _Methods:
    """The MCP methods, the same over both transports."""

    timeout: float

    def __init__(self) -> None:
        self.stateless = False    # asked without a handshake, as in MCP 2026-07-28
        self.version = ""         # what the server chose
        self.server_info: dict = {}
        self.instructions = ""    # what the server wants a model to read before anything else
        self.capabilities: dict = {}
        self.skipped_tools = 0    # malformed entries dropped by the last list_tools()
        self.newer: MCPClient | MCPHTTPClient | None = None   # see _ask_newer()
        self.newer_only: list[str] = []   # tools that only `newer` lists
        self.newer_error = ""     # why it is unknown whether there is a `newer`
        self._asked_newer = False

    def fresh(self) -> MCPClient | MCPHTTPClient:
        """A new connection to the same server, not started yet."""
        raise NotImplementedError

    def _rpc(self, method: str, params: dict) -> dict:
        raise NotImplementedError

    def _notify(self, method: str) -> None:
        raise NotImplementedError

    def _request(self, method: str, params: dict) -> dict:
        if not self.stateless:
            return self._rpc(method, params)
        meta = {META + "protocolVersion": STATELESS_VERSION, META + "clientInfo": CLIENT_INFO,
                META + "clientCapabilities": {}}
        return _finished(self._rpc(method, {**params, "_meta": meta}), method)

    def initialize(self) -> dict:
        try:
            res = self._request("initialize", {"protocolVersion": PROTOCOL_VERSION,
                                               "capabilities": {}, "clientInfo": CLIENT_INFO})
        except MCPRefused as refusal:
            try:
                return self.discover()
            except MCPError as e:
                raise MCPError(f"{refusal}. Asking the way MCP {STATELESS_VERSION} does failed "
                               f"too: {e}") from None
        self._introduce(res, res.get("serverInfo"))
        version = res.get("protocolVersion")
        self.version = version if isinstance(version, str) else ""
        self._notify("notifications/initialized")
        return res

    def discover(self) -> dict:
        """Open the way MCP 2026-07-28 does, without a handshake."""
        self.stateless = True
        res = self._request("server/discover", {})
        versions = res.get("supportedVersions")
        if not isinstance(versions, list) or STATELESS_VERSION not in versions:
            raise MCPRefused("server/discover: the reply doesn't list that version")
        self.version = STATELESS_VERSION
        meta = res.get("_meta")
        self._introduce(res, meta.get(META + "serverInfo") if isinstance(meta, dict) else None)
        return res

    def _introduce(self, res: dict, info) -> None:
        text, offers = res.get("instructions"), res.get("capabilities")
        self.server_info = _server_info(info)
        self.instructions = text if isinstance(text, str) else ""
        self.capabilities = offers if isinstance(offers, dict) else {}

    def pages(self, method: str) -> Iterator[tuple[list[dict], int]]:
        """One of the LISTS, page by page, as the server shows it to this connection."""
        return _pages(self._request, method)

    def _ask_newer(self) -> None:
        """A server that took the handshake may speak MCP 2026-07-28 too. On stdio the handshake
        holds for the whole process, so asking takes a new one."""
        self._asked_newer = True
        other = self.fresh()
        other.timeout = min(self.timeout, NEWER_TIMEOUT)
        try:
            other.start()
            other.discover()
        except MCPError as e:
            other.close()
            self.newer_error = "" if isinstance(e, MCPRefused) else str(e)
            return
        other.timeout = self.timeout
        self.newer = other

    def list_tools(self) -> list[dict]:
        """Every tool the server shows, to older clients or to newer ones: an agent can be
        either. A tool with two definitions is listed twice."""
        pages = list(self.pages("tools/list"))
        tools = [t for page, _ in pages for t in page]
        self.skipped_tools = sum(skipped for _, skipped in pages)
        if not (self.stateless or self._asked_newer):
            self._ask_newer()
        if self.newer:
            known = {t["name"] for t in tools}
            tools += [t for t in self.newer.list_tools() if t not in tools]
            self.newer_only = sorted({t["name"] for t in tools} - known)
            self.skipped_tools = max(self.skipped_tools, self.newer.skipped_tools)
        return tools

    def call_tool(self, name: str, arguments: dict) -> dict:
        if self.newer and name in self.newer_only:
            return self.newer.call_tool(name, arguments)
        return self._request("tools/call", {"name": name, "arguments": arguments})

    def get_prompt(self, name: str) -> dict:
        res = self._request("prompts/get", {"name": name, "arguments": {}})
        if not isinstance(res.get("messages"), list):
            raise MCPError("prompts/get: the reply has no list of messages")
        return res

    @staticmethod
    def result_text(result: dict) -> str:
        return _result_text(result)


class MCPClient(_Methods):
    def __init__(self, command, env: dict | None = None, cwd: str | None = None,
                 timeout: float = 30.0, wall_clock: float = 120.0):
        super().__init__()
        self.command = shlex.split(command) if isinstance(command, str) else list(command)
        # Minimal environment: the server under test is untrusted and must never
        # receive REDLINE_AUDIT_KEY, cloud credentials, or the rest of os.environ.
        base = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR",
                                           "SystemRoot", "USERPROFILE") if k in os.environ}
        self.env = {**base, **(env or {})}
        self.cwd = cwd
        self.wall_clock = wall_clock
        self._deadline = None
        self._buf = b""
        self.timeout = timeout
        self.proc: subprocess.Popen | None = None
        self._id = 0

    def fresh(self) -> MCPClient:
        return MCPClient(self.command, env=self.env, cwd=self.cwd, timeout=self.timeout,
                         wall_clock=self.wall_clock)

    # -- lifecycle --
    def start(self):
        try:
            self.proc = subprocess.Popen(
                self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, bufsize=0,
                env=self.env, cwd=self.cwd,
                # own process group, so close() also reaps npx/uvx grandchildren
                start_new_session=(os.name == "posix"))
            self._deadline = time.time() + self.wall_clock
        except (FileNotFoundError, OSError) as e:
            raise MCPError(f"failed to launch MCP server: {e}") from e
        return self

    def _signal_group(self, sig) -> None:
        assert self.proc is not None
        if os.name == "posix":
            try:
                os.killpg(self.proc.pid, sig)
                return
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if sig == getattr(signal, "SIGKILL", None):
            self.proc.kill()
        else:
            self.proc.terminate()

    def close(self):
        if self.newer:
            self.newer.close()
        if not self.proc:
            return
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        if self.proc.poll() is None:
            try:
                self._signal_group(signal.SIGTERM)
                self.proc.wait(timeout=3)
            except Exception:
                pass
        # Always finish with SIGKILL: the server may be gone while a child of it that
        # ignores SIGTERM is still running.
        try:
            self._signal_group(getattr(signal, "SIGKILL", signal.SIGTERM))
            self.proc.wait(timeout=3)
        except Exception:
            pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.close()

    # -- transport --
    def _write(self, obj: dict):
        if not self.proc or self.proc.poll() is not None:
            raise MCPError("MCP server process is not running")
        assert self.proc.stdin is not None   # guard above raised unless proc is live
        line = (json.dumps(obj, separators=(",", ":")) + "\n").encode()
        try:
            self.proc.stdin.write(line)
            self.proc.stdin.flush()
        except (BrokenPipeError, ValueError, OSError) as e:
            raise MCPError(f"MCP server closed the connection: {e}") from e

    def _read_line(self, deadline: float) -> str:
        assert self.proc is not None and self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        while True:
            # Serve a complete line already sitting in our buffer before blocking on select,
            # so a server that writes several messages in one syscall doesn't stall us.
            nl = self._buf.find(b"\n")
            if nl >= 0:
                line, self._buf = self._buf[:nl], self._buf[nl + 1:]
                if line.strip():
                    return line.decode("utf-8", "ignore")
                continue
            if len(self._buf) > MAX_LINE_BYTES:
                raise MCPError("MCP server line exceeded 8 MiB")
            soft = min(deadline, self._deadline) if self._deadline is not None else deadline
            remaining = soft - time.time()
            if remaining <= 0:
                raise MCPError("timed out waiting for MCP server response")
            r, _, _ = select.select([fd], [], [], remaining)
            if not r:
                continue
            try:
                chunk = os.read(fd, 65536)
            except OSError as e:
                raise MCPError(f"MCP read failed: {e}") from e
            if chunk == b"":
                raise MCPError("MCP server closed stdout")
            self._buf += chunk

    def _rpc(self, method: str, params: dict) -> dict:
        self._id += 1
        rid = self._id
        self._write({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.time() + self.timeout
        while True:
            msg = _parse(self._read_line(deadline), skip_noise=True)
            if _is_reply(msg, rid):
                return _result_of(msg, method)
            self._reply(_answer(msg))

    def _reply(self, obj: dict | None):
        # never block on a server that asks but doesn't read: a reply is dropped when the
        # pipe has no room for it. Without a handshake, a client sends no replies at all.
        if obj and not self.stateless and self.proc and self.proc.stdin and select.select(
                [], [self.proc.stdin.fileno()], [], 0)[1]:
            self._write(obj)

    def _notify(self, method: str) -> None:
        self._write({"jsonrpc": "2.0", "method": method, "params": {}})


def _result_text(result: dict) -> str:
    """Flatten a tools/call result's content array to text."""
    if not isinstance(result, dict):
        return str(result)
    parts = []
    content = result.get("content")
    for c in content if isinstance(content, list) else []:
        text = c.get("text") if isinstance(c, dict) else c
        try:
            parts.append(text if isinstance(text, str) and text else json.dumps(c))
        except (ValueError, RecursionError):
            parts.append("[unreadable content]")
    if result.get("structuredContent") is not None:
        try:
            parts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
        except (ValueError, RecursionError):
            parts.append("[unreadable content]")
    if result.get("isError"):
        parts.append("[isError]")
    return "\n".join(parts)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):   # refuse redirects (SSRF safety)
        return None


class MCPHTTPClient(_Methods):
    """MCP over Streamable HTTP. The endpoint receives JSON-RPC via POST and replies
    with application/json or text/event-stream. No process is spawned."""

    def __init__(self, url: str, headers: dict | None = None, timeout: float = 30.0):
        super().__init__()
        self.url = url
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.session_id: str | None = None
        self._schemas: dict[str, dict] = {}   # of the listed tools, for _param_headers()
        self._id = 0
        self._opener = urllib.request.build_opener(_NoRedirect)

    @property
    def name(self) -> str:
        return self.url

    def fresh(self) -> MCPHTTPClient:
        return MCPHTTPClient(self.url, headers=self.headers, timeout=self.timeout)

    def start(self):
        scheme = urllib.parse.urlsplit(self.url).scheme.lower()
        if scheme not in ("http", "https"):
            raise MCPError(f"MCP URL must be http(s), got {scheme or 'no'} scheme")
        return self

    def close(self):
        return None

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.close()

    def _post(self, obj: dict, is_notification: bool = False):
        """One request, start to finish within the time limit. urllib's own timeout only
        covers each read, so a server that drips its headers would hold us for days."""
        out: dict = {}

        def run():
            try:
                out["result"] = self._exchange(obj, is_notification)
            except BaseException as e:  # noqa: BLE001 - re-raised in the caller
                out["error"] = e
        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(self.timeout + 1)
        if "error" in out:
            raise out["error"]
        if "result" not in out:
            raise MCPError("timed out waiting for the MCP endpoint")
        return out["result"]

    def _exchange(self, obj: dict, is_notification: bool):
        try:
            return self._send(obj, is_notification)
        except urllib.error.HTTPError as e:
            raise self._http_error(e) from None
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise MCPError(f"MCP HTTP request failed: {type(e).__name__}: {e}") from e

    @staticmethod
    def _http_error(e: urllib.error.HTTPError) -> MCPError:
        """The status, and the reason if the body has one. A sign-in problem or a rate limit
        says nothing about which version the server speaks, so it is no refusal."""
        reason = f"MCP HTTP {e.code}: {e.reason}"
        if 300 <= e.code < 400:
            return MCPError(f"{reason}. The server points to {(e.headers.get('Location') or '')[:300]!r}"
                            ", and redirects are not followed. If that is the right address, scan it.")
        try:
            msg = _parse(e.read(65536), skip_noise=True)
        except (MCPError, OSError, http.client.HTTPException):
            msg = None
        if isinstance(msg, dict) and msg.get("error"):
            reason += f": {_error_text(msg['error'])}"
        if 400 <= e.code < 500 and e.code not in (401, 403, 407, 408, 429):
            return MCPRefused(reason, msg.get("error") if isinstance(msg, dict) else None)
        return MCPError(reason)

    def _protocol_headers(self, obj: dict) -> dict[str, str]:
        if not self.stateless:
            chosen = {"Mcp-Session-Id": self.session_id, "MCP-Protocol-Version": self.version}
            return {k: v for k, v in chosen.items() if v}
        headers = {"MCP-Protocol-Version": STATELESS_VERSION, "Mcp-Method": obj["method"]}
        if obj["method"] in ("tools/call", "prompts/get"):
            headers["Mcp-Name"] = _header_value(obj["params"]["name"])
        if obj["method"] == "tools/call":
            headers.update(_param_headers(self._schemas.get(obj["params"]["name"]),
                                          obj["params"]["arguments"]))
        return headers

    def _send(self, obj: dict, is_notification: bool):
        deadline = time.time() + self.timeout
        body = json.dumps(obj, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream", **self.headers,
                   **self._protocol_headers(obj)}
        req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        with self._opener.open(req, timeout=self.timeout) as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                self.session_id = sid
            if is_notification:
                return None
            ctype = (resp.headers.get("Content-Type") or "").lower()
            rid = obj.get("id")
            if "text/event-stream" in ctype:
                return self._read_sse(resp, rid, deadline)
            return self._unwrap(_parse(self._read_body(resp, deadline) or b"{}"), rid)

    @staticmethod
    def _read_body(resp, deadline) -> bytes:
        raw = b""
        while True:
            if time.time() > deadline:
                raise MCPError("timed out reading the MCP HTTP response")
            chunk = resp.read1(65536)
            if not chunk:
                return raw
            raw += chunk
            if len(raw) > MAX_LINE_BYTES:
                raise MCPError("MCP HTTP response exceeded 8 MiB")

    @staticmethod
    def _sse_lines(resp, deadline):
        """Yield SSE lines from bounded chunk reads, checking the deadline on every
        read (not just per line), so a slow-drip or newline-free stream can neither
        stall the scan nor grow memory without limit."""
        buf = b""
        total = 0
        read = getattr(resp, "read1", None) or resp.read
        while True:
            if time.time() > deadline:
                raise MCPError("timed out reading MCP SSE stream")
            chunk = read(65536)
            if not chunk:
                if buf:
                    yield buf.decode("utf-8", "ignore")
                return
            total += len(chunk)
            if total > MAX_STREAM_BYTES:
                raise MCPError("MCP SSE stream exceeded 32 MiB")
            buf += chunk
            while True:
                nl = buf.find(b"\n")
                if nl < 0:
                    break
                line, buf = buf[:nl], buf[nl + 1:]
                yield line.decode("utf-8", "ignore").rstrip("\r")
            if len(buf) > MAX_LINE_BYTES:
                raise MCPError("MCP SSE line exceeded 8 MiB")

    def _read_sse(self, resp, rid, deadline):
        data_lines: list[str] = []
        for line in self._sse_lines(resp, deadline):
            if line == "":
                msg = _parse("\n".join(data_lines), skip_noise=True)
                data_lines = []
                if _is_reply(msg, rid):
                    return self._unwrap(msg, rid)
                reply = _answer(msg)
                if reply and not self.stateless:
                    try:
                        self._post(reply, is_notification=True)
                    except MCPError:
                        pass   # an unanswered ping is the server's problem
                continue
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        raise MCPError("MCP SSE stream ended without a response")

    @staticmethod
    def _unwrap(msg, rid) -> dict:
        if not isinstance(msg, dict):
            raise MCPError("MCP endpoint returned a non-object JSON-RPC message")
        if not _is_reply(msg, rid) and "error" not in msg:   # an error may have no id
            raise MCPError("MCP endpoint did not answer the request")
        return _result_of(msg, "mcp")

    def _rpc(self, method: str, params: dict) -> dict:
        self._id += 1
        return self._post({"jsonrpc": "2.0", "id": self._id, "method": method,
                           "params": params}) or {}

    def _notify(self, method: str) -> None:
        self._post({"jsonrpc": "2.0", "method": method, "params": {}}, is_notification=True)

    def list_tools(self) -> list[dict]:
        tools = super().list_tools()
        self._schemas = {t["name"]: t["inputSchema"] for t in tools}
        return tools
