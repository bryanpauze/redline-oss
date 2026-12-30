"""`exfil-cert` and `verify-evidence`: lethal-trifecta certificate + verification."""
from __future__ import annotations

import json

from ..shared import CLIError, plain, write_json


def cmd_exfil_cert(a) -> int:
    from ...core.exfilcert import CLEAN, LEAK, certify_graph, certify_mcp
    if a.tools:
        with open(a.tools) as f:
            doc = certify_graph(json.load(f), mitigations=a.mitigation)
    elif a.mcp_url:
        doc = certify_mcp(a.mcp_url, "http", mitigations=a.mitigation)
    elif a.mcp_command:
        doc = certify_mcp(a.mcp_command, "stdio", mitigations=a.mitigation)
    else:
        raise CLIError("pass --tools, --mcp-command, or --mcp-url")
    signed = (doc.get("signature") or {}).get("signed")
    print(f"\n  Exfiltration certificate for {doc['target']}  "
          + ("(signed, HMAC-SHA256)" if signed else "(UNSIGNED: set REDLINE_AUDIT_KEY to sign)"))
    print(f"  VERDICT: {doc['status'].upper()}\n  {doc['verdict']}")
    if doc.get("mcp_versions"):
        print("  Tools: as the server lists them for MCP "
              + plain(" and ".join(v or "(no version given)" for v in doc["mcp_versions"])))
    for version in doc.get("mcp_unanswered", []):
        print(f"  Note : no usable answer when asked in MCP {version}, so a tool that the server "
              "shows only to newer clients would be missing here")
    for path in doc["exfiltration_paths"]:
        for title, names in (("way out", path["sink"]),
                             ("not ruled out", path["sink_not_ruled_out"])):
            for name in names[:5]:
                print(f"    {title}: " + plain(f"{name}: {doc['sink_reasons'].get(name, '')}"))
            if len(names) > 5:
                print(f"    and {len(names) - 5} more")
    if doc["taken_on_trust"]:
        print("  Taken on your word, not checked:")
        for item in doc["taken_on_trust"]:
            print("    " + plain(item))
    if doc["status"] == CLEAN:
        print("  Not covered, because a tool list doesn't show it:")
        for item in doc["not_covered"]:
            print("    " + item)
    if a.out:
        write_json(a.out, doc)
    return {CLEAN: 0, LEAK: 1}.get(doc["status"], 2)


def cmd_verify_evidence(a) -> int:
    from ...core.evidence import verify_document
    with open(a.path) as f:
        r = verify_document(json.load(f))
    print(f"  {'VALID' if r['ok'] else 'INVALID'}: {r['reason']}")
    return 0 if r["ok"] else 1


def register(sub) -> None:
    from ...core.exfilcert import MITIGATIONS
    xc = sub.add_parser("exfil-cert", help="check whether private data can get out through an "
                                           "agent's tools")
    xc.add_argument("--mcp-command", default=None)
    xc.add_argument("--mcp-url", default=None)
    xc.add_argument("--tools", default=None, help="tool-list JSON instead of a live MCP server")
    xc.add_argument("--mitigation", action="append", default=[],
                    choices=sorted(MITIGATIONS),
                    help="a control you have in place (taken on your word, not checked)")
    xc.add_argument("--out", default=None)
    xc.set_defaults(func=cmd_exfil_cert)

    ve = sub.add_parser("verify-evidence", help="verify a signed certificate (key: REDLINE_AUDIT_KEY)")
    ve.add_argument("path")
    ve.set_defaults(func=cmd_verify_evidence)
