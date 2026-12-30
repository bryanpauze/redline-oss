"""A small MCP server that speaks only version 2026-07-28 and refuses everything the
specification tells a server to refuse. Runs over stdio as a script; the tests serve it over
HTTP. With the argument "both" it also takes the handshake of older clients."""
from __future__ import annotations

import base64
import json
import sys

VERSION = "2026-07-28"
META = "io.modelcontextprotocol/"
TEXT = {"type": "string"}
TOOLS = [
    {"name": "echo", "description": "Repeat a text.", "annotations": {"readOnlyHint": True},
     "inputSchema": {"type": "object", "properties": {"text": TEXT}, "required": ["text"]}},
    {"name": "sök ✓", "description": "Search the notes.",
     "inputSchema": {"type": "object", "properties": {
         "region": {**TEXT, "x-mcp-header": "Region"},
         "dry": {"type": "boolean", "x-mcp-header": "Dry-Run"},
         "page": {"type": "object", "properties": {
             "size": {"type": "integer", "x-mcp-header": "Page-Size"}}},
         "query": TEXT}}},
    {"name": "book", "description": "Book a table.",
     "inputSchema": {"type": "object", "properties": {"when": TEXT}}},
]
PROMPTS = [
    {"name": "find", "description": "Look something up.",
     "arguments": [{"name": "topic", "required": True}]},
    {"name": "tag", "description": "Suggest a tag."},
    {"name": "återblick ✓", "description": "Sum up the notes.", "arguments": [{"name": "day"}]},
]
RESOURCES = [{"name": "today", "uri": "notes://today", "description": "The notes of today."}]
TEMPLATES = [{"name": "day", "uriTemplate": "notes://{day}", "description": "One day's notes."}]
LISTS = {"tools/list": ("tools", TOOLS), "prompts/list": ("prompts", PROMPTS),
         "resources/list": ("resources", RESOURCES),
         "resources/templates/list": ("resourceTemplates", TEMPLATES)}
PAGE = 2   # entries on one page of a list


class Refused(Exception):
    def __init__(self, status: int, code: int, message: str, **data):
        super().__init__(message)
        self.status = status
        self.error = {"code": code, "message": message, **({"data": data} if data else {})}


def _decoded(value: str | None) -> str | None:
    if value and value.startswith("=?base64?") and value.endswith("?="):
        return base64.b64decode(value[9:-2]).decode()
    return value


def _expected_headers(msg: dict) -> dict[str, str]:
    wanted = {"mcp-method": msg["method"]}
    if msg["method"] == "prompts/get":
        wanted["mcp-name"] = msg["params"]["name"]
    if msg["method"] == "tools/call":
        args = msg["params"].get("arguments", {})
        wanted["mcp-name"] = msg["params"]["name"]
        if wanted["mcp-name"] == TOOLS[1]["name"]:
            values = {"region": args.get("region"), "dry-run": args.get("dry"),
                      "page-size": args.get("page", {}).get("size")}
            wanted |= {f"mcp-param-{k}": json.dumps(v) if not isinstance(v, str) else v
                       for k, v in values.items() if v is not None}
    return wanted


def _check(msg: dict, headers: dict[str, str] | None) -> None:
    if msg["method"] not in ("server/discover", "tools/call", "prompts/get", *LISTS):
        raise Refused(404, -32601, f"Method not found. This server speaks MCP {VERSION}")
    meta = msg.get("params", {}).get("_meta", {})
    if headers is not None:
        sent = {k: _decoded(v) for k, v in headers.items()
                if k in ("mcp-method", "mcp-name") or k.startswith("mcp-param-")}
        if headers.get("mcp-protocol-version") != meta.get(META + "protocolVersion"):
            raise Refused(400, -32020, "Header mismatch: MCP-Protocol-Version")
        if sent != _expected_headers(msg):
            raise Refused(400, -32020, f"Header mismatch: {sent} for {_expected_headers(msg)}")
    if meta.get(META + "protocolVersion") != VERSION:
        raise Refused(400, -32022, "Unsupported protocol version", supported=[VERSION],
                      requested=meta.get(META + "protocolVersion"))
    if not isinstance(meta.get(META + "clientCapabilities"), dict):
        raise Refused(400, -32602, "_meta has no clientCapabilities")


def _result(msg: dict) -> dict:
    params = msg["params"]
    if msg["method"] == "server/discover":
        return {"resultType": "complete", "supportedVersions": [VERSION],
                "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                "instructions": "Search the notes first.", "ttlMs": 0, "cacheScope": "private",
                "_meta": {META + "serverInfo": {"name": "stateless", "version": "1"}}}
    if msg["method"] in LISTS:
        key, entries = LISTS[msg["method"]]
        start = int(params.get("cursor", 0))
        more = {"nextCursor": str(start + PAGE)} if start + PAGE < len(entries) else {}
        return {"resultType": "complete", key: entries[start:start + PAGE], "ttlMs": 0,
                "cacheScope": "private", **more}
    if msg["method"] == "prompts/get":
        given = params.get("arguments")
        for arg in next(p for p in PROMPTS if p["name"] == params["name"]).get("arguments", []):
            # like the TypeScript SDK, which wants an object even if every argument is optional
            if not isinstance(given, dict) or arg.get("required") and arg["name"] not in given:
                raise Refused(400, -32602, f"Invalid arguments for prompt {params['name']}")
        return {"resultType": "complete", "messages": [
            {"role": "user", "content": {"type": "text", "text": "Sum up the notes."}}]}
    if params["name"] == "book":
        return {"resultType": "input_required", "inputRequests": {}, "requestState": "x"}
    text = params["arguments"].get("text", "") if params["name"] == "echo" else "3 notes"
    return {"resultType": "complete", "content": [{"type": "text", "text": text}]}


def answer(msg: dict, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    """The HTTP status and the reply. `headers` have lower-case names; None means stdio."""
    try:
        _check(msg, headers)
        return 200, {"jsonrpc": "2.0", "id": msg["id"], "result": _result(msg)}
    except Refused as e:
        return e.status, {"jsonrpc": "2.0", "id": msg.get("id"), "error": e.error}


def both(msg: dict, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    """Also takes the handshake, but shows a client that opens with one a shorter list."""
    if META + "protocolVersion" in msg.get("params", {}).get("_meta", {}):
        return answer(msg, headers)
    known: dict = {
        "initialize": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                       "serverInfo": {"name": "both", "version": "1"}},
        "notifications/initialized": {}, "tools/list": {"tools": TOOLS[:1]}}
    if msg["method"] in known:
        return 200, {"jsonrpc": "2.0", "id": msg.get("id"), "result": known[msg["method"]]}
    return 400, {"jsonrpc": "2.0", "id": msg.get("id"),
                 "error": {"code": -32601, "message": "Method not found"}}


if __name__ == "__main__":
    respond = both if sys.argv[1:] == ["both"] else answer
    for line in sys.stdin:
        request = json.loads(line)
        if "id" in request:
            print(json.dumps(respond(request)[1]), flush=True)
