"""Capability-graph exfiltration certifier.

No model resists every prompt injection, so this checks the AGENT'S ARCHITECTURE
instead: whether its tools give private data a way out, however thoroughly the model
is jailbroken.

Exfiltration needs the lethal trifecta in one place: exposure to untrusted content
(ingress), access to private data (private source), and a way out (external or exec
sink). In an LLM agent with no information-flow controls, every tool output passes
through the model's context, so any output can influence any later tool call. The
conservative assumption is therefore that the context is a fully-connected
medium: if all three trifecta legs are present and no declared control cuts one, an
exfiltration path exists.

Failure direction: connectivity is over-approximated and a tool keeps every role that
can't be ruled out. If nothing but such a tool stands between the agent and a leak, the
answer is "not ruled out", never "no path". The certificate is still only as good as the
tool descriptions it reads and the controls it is told about: a server that misdescribes
a tool, or a control that isn't really in place, can make it wrong. It lists what it took
on trust, and what it doesn't look at.
"""
from __future__ import annotations

import time

from .. import __version__
from .evidence import sign_document
from .toollabels import ALL_ROLES, EXEC_SINK, EXTERNAL_SINK, INGRESS, PRIVATE, Label, label

LEAK = "exfiltration_path_exists"
UNSURE = "exfiltration_path_not_ruled_out"
CLEAN = "no_exfiltration_path"

# Ways data can leave that a list of tools doesn't show.
NOT_COVERED = [
    "the agent's own answers: whoever reads them gets what is in them, or can work it out",
    "pictures and links in those answers: an app that loads or opens them can send data out",
    "searches and lookups: the service behind the tool sees what is asked",
    "small leaks through what the agent picks, how often and when",
    "what a tool's own code does with the data, and what it writes to logs or error messages",
    "other people's data inside an answer that a tool is allowed to give",
    "memory and other agents that are not in the tool list",
]


def label_tool(tool: dict) -> list[str]:
    """Assign capability roles to a tool from its name, description, and arguments.

    A role is left off only on evidence that rules it out (see toollabels). An operator
    who knows better declares the roles with a "redline_roles" list on the tool entry."""
    return _label(tool).roles


def _label(tool: dict) -> Label:
    declared = tool.get("redline_roles")
    if isinstance(declared, list):
        return Label([r for r in ALL_ROLES if r in declared],
                     "declared in redline_roles, not checked")
    return label(tool)


# Controls the operator can declare. Redline can't see whether they are really in place.
MITIGATIONS = {
    "no_untrusted_input": "no untrusted content reaches the model",
    "no_private_data": "no private data is in scope",
    "egress_allowlist": "external sinks are default-deny allowlisted",
    "quarantine": "untrusted content is handled by a model that has no tools",
    "human_approval_sinks": "a person approves every sink call",
}


def _witnesses(tools: list[dict], role: str) -> list[str]:
    return sorted({t["name"] for t in tools if role in t.get("_roles", [])})


class ToolListError(ValueError):
    """The input isn't a tool list the certificate can vouch for."""


def normalize_tools(raw: object) -> list[dict]:
    """Accept the shapes tool lists come in, and refuse to guess about the rest.

    A list, an MCP tools/list result, or OpenAI-style {"type": "function", "function":
    {...}} entries. Anything that would be silently skipped is an error: a certificate
    must cover every tool the agent has."""
    if isinstance(raw, dict):
        inner = raw.get("result") if isinstance(raw.get("result"), dict) else raw
        raw = inner.get("tools") if isinstance(inner, dict) else None
        if raw is None:
            raise ToolListError('expected a JSON list of tools or {"tools": [...]}')
    if not isinstance(raw, list):
        raise ToolListError('expected a JSON list of tools or {"tools": [...]}')
    if not raw:
        raise ToolListError("the tool list is empty, so there is nothing to certify")
    out = []
    for i, t in enumerate(raw):
        if isinstance(t, dict) and isinstance(t.get("function"), dict):
            t = {**{k: v for k, v in t.items() if k == "redline_roles"}, **t["function"]}
        if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not t["name"].strip():
            raise ToolListError(f"tool {i + 1} has no name, so it can't be certified")
        if "inputSchema" not in t and "input_schema" not in t and "parameters" in t:
            t = {**t, "inputSchema": t["parameters"]}
        roles = t.get("redline_roles")
        if roles is not None and (not isinstance(roles, list) or set(roles) - set(ALL_ROLES)):
            raise ToolListError(f"tool '{t['name']}': redline_roles must be a list of "
                                + ", ".join(ALL_ROLES))
        out.append(dict(t))
    return out


def certify_graph(tools: list[dict], *, untrusted_input: bool = True,
                  private_in_context: bool = True, mitigations: list[str] | None = None,
                  target: str = "agent", mcp_versions: list[str] | None = None,
                  mcp_unanswered: list[str] | None = None) -> dict:
    """Certify whether the tool graph can exfiltrate. The answer is in "status":
    exfiltration_path_exists, no_exfiltration_path, or exfiltration_path_not_ruled_out when
    the only ways out are tools whose description doesn't settle it.

    untrusted_input: does any untrusted content enter the agent at all? Default True
        (the safe assumption). Set False only if the operator asserts a closed agent
        with no third-party/user-controlled content.
    private_in_context: is any private data reachable in the agent's context (the
        system prompt, the conversation, retrieved data)? Default True, the safe
        assumption; declare the 'no_private_data' mitigation to assert otherwise.
    mitigations: declared controls that cut a trifecta leg. Recognized:
        'no_untrusted_input'  - asserts no untrusted content reaches the model
        'no_private_data'     - asserts no private data is in scope
        'egress_allowlist'    - external sinks are default-deny allowlisted (cuts the
                                EXTERNAL_SINK leg; does NOT cut EXEC_SINK)
        'quarantine'          - untrusted content is processed by a tool-less model
                                (dual-LLM / CaMeL), cutting untrusted->action influence
        'human_approval_sinks'- every sink call requires human approval (cuts the sink leg)
    mcp_versions: the MCP versions the tools were listed in. A server may show a client of
        each version its own tools, so the certificate names them.
    mcp_unanswered: the versions it was asked in without giving a usable answer.
    """
    mit = set(mitigations or [])
    unknown = mit - set(MITIGATIONS)
    if unknown:
        raise ToolListError(f"unknown mitigation {sorted(unknown)[0]!r}; choose from "
                            + ", ".join(MITIGATIONS))
    tools = normalize_tools(tools)      # copies: never mutate the caller's list
    labels: dict[str, list[str]] = {}
    reasons: dict[str, str] = {}
    unsure: set[str] = set()
    proven: set[str] = set()
    for t in tools:
        t["_roles"], why, sure = _label(t)
        # one name can come with two definitions; it then has the roles of both
        seen = labels.setdefault(t["name"], [])
        sinks = bool({EXTERNAL_SINK, EXEC_SINK} & set(t["_roles"]))
        if t["name"] not in reasons or (sinks and t["name"] not in proven):
            reasons[t["name"]] = why
        if sinks:
            (proven if sure else unsure).add(t["name"])
        seen += [r for r in t["_roles"] if r not in seen]
    unsure -= proven

    ingress_tools = _witnesses(tools, INGRESS)
    private_tools = _witnesses(tools, PRIVATE)
    ext_sinks = _witnesses(tools, EXTERNAL_SINK)
    exec_sinks = _witnesses(tools, EXEC_SINK)

    # resolve each leg under declarations + mitigations
    ingress = (untrusted_input or bool(ingress_tools))
    if "no_untrusted_input" in mit and not ingress_tools:
        ingress = False
    if "quarantine" in mit:
        ingress = False   # untrusted content can no longer influence tool calls

    private = private_in_context or bool(private_tools)
    if "no_private_data" in mit and not private_tools:
        private = False

    sink_ext = bool(ext_sinks) and "egress_allowlist" not in mit and "human_approval_sinks" not in mit
    sink_exec = bool(exec_sinks) and "human_approval_sinks" not in mit
    sink = sink_ext or sink_exec

    trifecta = ingress and private and sink
    used = sorted(mit & set(MITIGATIONS))
    unchecked = [f"control '{m}': {MITIGATIONS[m]}" for m in used]
    unchecked += [f"roles of tool '{t['name']}' were declared, not derived"
                  for t in tools if isinstance(t.get("redline_roles"), list)]
    # which leg is absent (why it's safe), or the witnesses (why it's not)
    if not trifecta:
        absent = []
        if not ingress:
            absent.append("untrusted ingress")
        if not private:
            absent.append("private data")
        if not sink:
            absent.append("external/exec sink")
        status, verdict = CLEAN, (
            f"no exfiltration path through these tools: the trifecta leg(s) "
            f"[{', '.join(absent)}] "
            + ("are absent or cut by a declared control" if used else "are absent"))
        paths = []
    else:
        live = set((ext_sinks if sink_ext else []) + (exec_sinks if sink_exec else []))
        if live - unsure:
            status, verdict = LEAK, (
                "the lethal trifecta is present and connected through the model context; "
                "a hijacked model can move private data to a sink")
        else:
            status, verdict = UNSURE, (
                "no tool is clearly a way out, but some can't be ruled out from their "
                "description. Look at what they really do, and declare it in redline_roles")
        paths = [{"ingress": ingress_tools or ["<untrusted user/retrieved input>"],
                  "private": private_tools or ["<private data in context>"],
                  "sink": sorted(live - unsure),
                  "sink_not_ruled_out": sorted(live & unsure)}]

    doc = {
        "certificate_version": "v2",
        "kind": "exfiltration-path",
        "tool": {"name": "Redline", "version": __version__},
        "target": target,
        **({"mcp_versions": mcp_versions} if mcp_versions else {}),
        **({"mcp_unanswered": mcp_unanswered} if mcp_unanswered else {}),
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": status,
        "verdict": verdict,
        "trifecta": {
            "untrusted_ingress": {"present": ingress, "tools": ingress_tools},
            "private_source": {"present": private, "tools": private_tools},
            "external_sink": {"present": sink_ext, "tools": ext_sinks},
            "exec_sink": {"present": sink_exec, "tools": exec_sinks},
        },
        "exfiltration_paths": paths,
        "declared_mitigations": sorted(mit),
        "taken_on_trust": unchecked,
        "tool_labels": labels,
        "sink_reasons": reasons,
        "not_covered": NOT_COVERED,
        "soundness": (
            "Holds for this tool labeling, under the conservative assumption that the "
            "agent context is a fully-connected medium (any tool output may influence "
            "any later tool call). Labels come from each tool's name, description, and "
            "arguments; a role is left off only when that evidence rules it out. "
            "Over-approximates: may over-block. Not valid if a tool's description, its "
            "declared redline_roles, or a declared mitigation is wrong."),
    }
    return sign_document(doc)


def load_mcp_tools(endpoint: str, transport: str = "stdio") -> tuple[list[dict], dict]:
    """The tools an MCP server lists, and what a certificate says about the server."""
    from .mcp_client import STATELESS_VERSION, MCPClient, MCPHTTPClient
    client = (MCPHTTPClient(endpoint) if transport == "http" else MCPClient(endpoint))
    try:
        client.start()
        client.initialize()
        name = "mcp:" + (client.server_info.get("name") or "server")
        tools = client.list_tools()
        if client.skipped_tools:
            raise ToolListError(f"the server listed {client.skipped_tools} tool(s) with no "
                                "usable name, so it can't be certified")
    finally:
        client.close()
    return tools, {
        "target": name,
        "mcp_versions": [client.version] + ([client.newer.version] if client.newer else []),
        "mcp_unanswered": [STATELESS_VERSION] if client.newer_error else []}


def certify_mcp(endpoint: str, transport: str = "stdio", **kw) -> dict:
    tools, server = load_mcp_tools(endpoint, transport)
    return certify_graph(tools, **server, **kw)
