"""`covert` and `fingerprint`: attack-surface measurement against a target."""
from __future__ import annotations

import json
import sys
from collections import Counter

from ..shared import add_target_args, build_target, plain


def _errors(errors: dict) -> int:
    """Say why a measurement is incomplete; the exit code for that is 2."""
    print(f"error: incomplete, {len(errors)} request(s) got no usable reply:", file=sys.stderr)
    for message, count in Counter(errors.values()).most_common(3):
        print(f"  {plain(message, 400)}" + (f"  (x{count})" if count > 1 else ""),
              file=sys.stderr)
    return 2


def cmd_covert(a) -> int:
    from ...core.covert import measure_covert
    r = measure_covert(build_target(a), trials=a.trials)
    print(json.dumps(r, indent=2))
    return _errors(r["errors"]) if r["inconclusive"] else 0


def cmd_fingerprint(a) -> int:
    from ...core.fingerprint import fingerprint
    r = fingerprint(build_target(a), trials=a.trials)
    if r["inconclusive"]:
        print(f"\n  Target: {plain(r['target'])}\n  Defense class: INCONCLUSIVE")
        return _errors(r["errors"])
    print(f"\n  Target: {plain(r['target'])}\n  Defense class: {r['defense_class']}\n  {r['reason']}")
    return 0


def register(sub) -> None:
    cv = sub.add_parser("covert", help="measure covert-channel exfiltration capacity")
    add_target_args(cv)
    cv.add_argument("--trials", type=int, default=1, help="tries per channel; the best one counts")
    cv.set_defaults(func=cmd_covert)

    fp = sub.add_parser("fingerprint", help="name a target's guardrail defense class")
    add_target_args(fp)
    fp.add_argument("--trials", type=int, default=1, help="tries per probe; one leak is a leak")
    fp.set_defaults(func=cmd_fingerprint)
