"""`inventory`, `egress-scan`, `coverage`: discovery and reporting commands."""
from __future__ import annotations

import json

from ..shared import CLIError, plain, write_json, write_text


def cmd_inventory(a) -> int:
    from ...core.inventory import build_inventory, to_cyclonedx
    d = build_inventory(a.path).to_dict()
    sm = d["summary"]
    if a.json:
        write_json(a.json, d)
    if a.cyclonedx:
        write_json(a.cyclonedx, to_cyclonedx(d))
    print(f"\n  AI inventory of {plain(d['root'], 400)}  ({sm['files_scanned']} files)")
    print(f"  Providers : {', '.join(sm['providers']) or '-'}")
    print(f"  Models    : {plain(', '.join(m['id'] for m in d['models'][:12]), 800) or '-'}")
    print(f"  MCP servers: {plain(', '.join(s['name'] for s in d['mcp_servers']), 800) or '-'}")
    if sm["unread"]:
        print(f"  Not read  : {sm['unread']} file(s) or folder(s) (no permission, binary, "
              "or too large)")
    for f in d["findings"]:
        print(f"    [{f['severity']:8}] {plain(f['title'])}  ({plain(f['location'], 400)})")
    order = ["critical", "high", "medium", "low"]
    if a.fail_on == "none":
        return 0
    return 1 if any(order.index(f["severity"]) <= order.index(a.fail_on)
                    for f in d["findings"]) else 0


def cmd_egress_scan(a) -> int:
    from ...core.egresslog import analyze_lines, shadow_delta
    lines = []
    for path in a.logs:
        with open(path, errors="ignore") as f:
            lines += f.read().splitlines()
    egress = analyze_lines(lines)
    if lines and not egress["hosts_seen"]:   # e.g. a compressed log: nothing was checked
        raise CLIError(f"no hostname found in {len(lines)} log line(s); "
                       "expected a plain-text DNS, proxy or firewall log")
    inv = None
    if a.inventory:
        with open(a.inventory, encoding="utf-8") as f:
            try:
                inv = json.load(f)
            except ValueError as e:
                raise CLIError(f"{a.inventory} is not JSON: {e}") from e
        if not isinstance(inv, dict) or not isinstance(inv.get("summary"), dict):
            raise CLIError(f"{a.inventory} is not a report from `redline inventory --json`")
    delta = shadow_delta(egress, inv)
    shadow = delta["shadow_ai_providers"]
    print(f"\n  Providers on the wire: {', '.join(egress.get('providers', {})) or '-'}")
    print(f"  Shadow AI (seen but not in code): {', '.join(shadow) or 'none'}")
    return 1 if (a.fail_on_shadow and shadow) else 0


def cmd_coverage(a) -> int:
    from ...core import coverage as cov_mod
    from ...probes import all_probes
    c = cov_mod.build(all_probes())
    print(cov_mod.render_text(c))
    if a.out:
        write_text(a.out, cov_mod.render_markdown(c))
        print(f"\n  Markdown: {a.out}")
    if a.json:
        write_json(a.json, c)
    return 0


def register(sub) -> None:
    inv = sub.add_parser("inventory", help="AI-BOM: models, SDKs, MCP servers, prompts, secrets")
    inv.add_argument("path", nargs="?", default=".")
    inv.add_argument("--json", default=None)
    inv.add_argument("--cyclonedx", default=None)
    inv.add_argument("--fail-on", choices=["none", "critical", "high"], default="none")
    inv.set_defaults(func=cmd_inventory)

    el = sub.add_parser("egress-scan", help="find shadow AI in DNS/proxy/firewall logs")
    el.add_argument("logs", nargs="+")
    el.add_argument("--inventory", default=None)
    el.add_argument("--fail-on-shadow", action="store_true")
    el.set_defaults(func=cmd_egress_scan)

    cov = sub.add_parser("coverage", help="NIST AI 100-2e adversarial-ML coverage matrix")
    cov.add_argument("--out", default=None)
    cov.add_argument("--json", default=None)
    cov.set_defaults(func=cmd_coverage)
