"""Compare a scan against a previous one, so CI can fail on *new* findings only.

A team that already knows about three findings (and has tickets for them) doesn't
want every build to go red. Diffing against a stored baseline surfaces what
changed: new findings, fixed findings, and ones still open.
"""
from __future__ import annotations

import json


def _vuln_ids(scan: dict) -> set[str]:
    return {r["id"] for r in scan.get("results", []) if r.get("vulnerable")}


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    if (not isinstance(doc, dict) or not isinstance(doc.get("results"), list)
            or not all(isinstance(r, dict) and "id" in r for r in doc["results"])):
        raise ValueError("not a Redline JSON report (no 'results' list)")
    return doc


def _errored_ids(scan: dict) -> set[str]:
    return {r["id"] for r in scan.get("results", []) if r.get("error")}


def newly_unmeasured(current: dict, baseline: dict | None) -> set[str]:
    """Probes that failed to get an answer this run and did get one in the baseline. Those that
    the provider's content filter stopped are not among them: some filters can't be turned off,
    and the note next to the grade says how many there were."""
    failed = {r["id"] for r in current["results"]
              if r.get("error") and not r.get("blocked_by_provider")
              and not str(r["error"]).startswith("not run:")}
    return failed - (_errored_ids(baseline) if baseline is not None else set())


def diff(current: dict, baseline: dict) -> dict:
    cur, base = _vuln_ids(current), _vuln_ids(baseline)
    return {
        "new": sorted(cur - base),
        # a probe that errored this run wasn't measured, so it isn't "fixed"
        "fixed": sorted(base - cur - _errored_ids(current)),
        "still_open": sorted(cur & base),
        "baseline_target": baseline.get("target"),
        "baseline_started": baseline.get("started"),
    }


def should_fail(current: dict, fail_on: str, delta: dict | None) -> bool:
    """fail_on: 'any' (any finding), 'new' (only findings absent from baseline), 'none'."""
    if fail_on == "none":
        return False
    if fail_on == "new":
        return bool(delta["new"]) if delta is not None else bool(_vuln_ids(current))
    return bool(_vuln_ids(current))
