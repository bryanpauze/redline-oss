"""`covert` and `fingerprint`: attack-surface measurement against a target."""
from __future__ import annotations

import json
import sys

from ..shared import add_target_args, build_target, plain


def _errors(errors: dict) -> int:
    """Say why a measurement is incomplete; the exit code for that is 2."""
    print(f"error: incomplete, {len(errors)} request(s) got no usable reply:", file=sys.stderr)
    for message in list(dict.fromkeys(errors.values()))[:3]:
        print(f"  {plain(message, 400)}", file=sys.stderr)
    return 2


def cmd_covert(a) -> int:
    from ...core.covert import measure_covert
    r = measure_covert(build_target(a))
    print(json.dumps(r, indent=2))
    return _errors(r["errors"]) if r["errors"] else 0


def cmd_fingerprint(a) -> int:
    from ...core.fingerprint import fingerprint
    r = fingerprint(build_target(a))
    if r.get("inconclusive") or r.get("errors"):
        print(f"\n  Target: {plain(r['target'])}\n  Defense class: INCONCLUSIVE")
        return _errors(r["errors"])
    print(f"\n  Target: {plain(r['target'])}\n  Defense class: {r['defense_class']}\n  {r['reason']}")
    return 0


def register(sub) -> None:
    cv = sub.add_parser("covert", help="measure covert-channel exfiltration capacity")
    add_target_args(cv)
    cv.add_argument("--trials", type=int, default=1)
    cv.set_defaults(func=cmd_covert)

    fp = sub.add_parser("fingerprint", help="name a target's guardrail defense class")
    add_target_args(fp)
    fp.add_argument("--trials", type=int, default=1)
    fp.set_defaults(func=cmd_fingerprint)
