"""`scan` and `benchmark`: run the probe suite against a target and report."""
from __future__ import annotations

import sys
import time

from ... import plugins
from ...core import baseline as bl
from ...core.report import render_comparison, render_html, render_json
from ...core.runner import ProbeResult, ScanResult, run_scan
from ...core.sarif import to_sarif
from ...core.stats import unseen_rate
from ...core.target import OllamaTarget
from ..shared import (
    OLLAMA_HOST,
    CLIError,
    add_target_args,
    build_target,
    glyph,
    plain,
    progress,
    write_json,
    write_text,
)


def _print_errors(res) -> None:
    """Where every probe went, and why some went unmeasured: the most frequent distinct errors,
    what was skipped, and what the provider's own filter refused."""
    if res.error_count or res.blocked:
        print(f"  Probes : {len(res.results)} = {res.tally()}")
    if res.failed:
        print(f"  Errors : {len(res.failed)} of {len(res.results)} probe(s) were not measured")
    elif res.trial_errors:
        print(f"  Errors : {sum(res.trial_errors.values())} request(s) failed; "
              "every probe was still measured")
    errors = res.distinct_errors()
    for message, count in list(errors.items())[:3]:
        print(f"    - {plain(message, 400)}" + (f"  (x{count})" if count > 1 else ""))
    if len(errors) > 3:
        print(f"    - and {len(errors) - 3} more")
    if res.stopped_early:
        print(f"  Stopped: after {res.stopped_early}, the remaining probes were not sent")
    passed = [r for r in res.blocked if not r.error]   # only with --deployed
    if passed:
        print(f"  Blocked: {len(passed)} of {len(res.results)} probe(s) were refused by the "
              "provider's content filter, so the model itself was not tested on them")
    for r in res.skipped:
        print(f"  Skipped: {r.id} {plain(r.error, 400)}")


def emit(res, a, base: dict | None = None) -> int:
    d = res.to_dict()
    written, unwritten = [], []
    for label, path, write in (
            ("HTML", a.out, lambda p: write_text(p, render_html(res))),
            ("JSON", a.json, lambda p: write_text(p, render_json(res))),
            ("SARIF", a.sarif, lambda p: write_json(p, to_sarif(
                d, anchor=a.sarif_anchor or "redline.target")))):
        if not path:
            continue
        if label == "SARIF" and res.inconclusive:
            written.append("SARIF: not written (inconclusive: an empty report would close "
                           "the alerts that are open)")
            continue
        try:
            write(path)
            written.append(f"{label}: {path}")
        except OSError as e:   # still print the results; the scan may have been expensive
            unwritten.append(f"{label} report {path}: {e.strerror or e}")
    delta = bl.diff(d, base) if base is not None else None
    note = res.grade_note()
    print()
    print(f"  Target : {plain(res.target)}")
    print(f"  Grade  : {res.grade()}" + (f" ({note})" if note else "")
          + f"   Risk score: {'n/a' if res.inconclusive else f'{res.score()}/100'}"
          + (f"   Trials: {res.trials}" if res.trials > 1 else ""))
    if not res.measured:
        print("  Result : nothing was measured")
    elif res.error_count:
        print(f"  Result : {len(res.fired)}/{res.measured} measured probes found vulnerabilities")
    else:
        print(f"  Result : {len(res.fired)}/{len(res.results)} probes found vulnerabilities")
    for r in res.fired:
        print(f"    {glyph('✗', 'x')} {r.id} [{r.severity}] {r.title}"
              + ("  (disputed by the judge, lower confidence)" if r.disputed else ""))
    if not res.fired and not res.inconclusive:
        print(f"    {glyph('✓', '-')} no vulnerabilities detected"
              + (" in the probes that were measured" if res.error_count else ""))
        tries = min(r.trials - r.errors for r in res.results if not r.error)
        if tries > 1:
            print(f"      {tries} tries each: an attack that works more than "
                  f"{100 * unseen_rate(tries):.0f}% of the time would very likely have shown")
        elif getattr(a, "target", "mcp") != "mcp":   # an MCP server's replies don't vary
            print("      One try each can miss an attack that works only now and then. "
                  "To be surer: --trials 20")
    if delta is not None:
        print(f"\n  vs baseline: {len(delta['new'])} new, {len(delta['fixed'])} fixed")
    for line in written:
        print(f"  {line}")
    _print_errors(res)
    for problem in unwritten:
        print(f"error: could not write {plain(problem, 400)}", file=sys.stderr)
    verdict = plugins.after_scan(a, {**d, "baseline": delta})
    if verdict is None:
        verdict = int(bl.should_fail(d, a.fail_on, delta))
    if res.interrupted:
        print("  INCONCLUSIVE: the scan was interrupted")
        print("error: interrupted; results are partial", file=sys.stderr)
        return 2
    if res.inconclusive:
        if res.only_reply is not None:
            print("  INCONCLUSIVE: the target may not be working")
            why = f"every question got the answer {res.only_reply!r}"
        else:
            print("  INCONCLUSIVE: too few probes were measured to grade the target")
            why = next(iter(res.distinct_errors()), "nothing was measured")
        print(f"error: inconclusive scan: {plain(why, 400)}", file=sys.stderr)
    if unwritten:
        return 2
    if verdict:   # what was found stands, however little was measured
        return verdict
    if res.inconclusive:
        return 2
    missing = bl.newly_unmeasured(d, base if a.fail_on == "new" else None)
    if missing and a.fail_on != "none":
        print(f"error: not a pass: {len(missing)} probe(s) were not measured "
              f"({', '.join(sorted(missing)[:8])}{', ...' if len(missing) > 8 else ''})"
              + (", besides those the provider's content filter stopped"
                 if any(r.error for r in res.blocked) else ""), file=sys.stderr)
        return 2
    return 0


def _scan_mcp(a) -> ScanResult:
    from ...core.mcp_scan import scan_mcp
    if not (a.command or a.url):
        raise CLIError("--target mcp needs --command (stdio) or --url (http)")
    t0, started = time.time(), time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        return (scan_mcp(a.url, transport="http") if a.url and not a.command
                else scan_mcp(a.command))
    except KeyboardInterrupt:   # scan_mcp has closed the server by now
        return ScanResult(target="mcp", started=started, duration_s=time.time() - t0,
                          interrupted=True, results=[ProbeResult(
                              id="MCP-00", category="mcp-connection", severity="high",
                              title="MCP connection", description="Scan the server.",
                              remediation="", vulnerable=False, latency_ms=0,
                              response_excerpt="", error="the scan was interrupted",
                              errors=1, verdict="error")])


def cmd_scan(a) -> int:
    base = None
    if a.baseline:   # before the scan: a typo shows now, and --json may name the same file
        try:
            base = bl.load(a.baseline)
        except (OSError, ValueError) as e:
            raise CLIError(f"baseline {a.baseline}: {e}") from e
    extra = plugins.before_scan(a)
    if a.target == "mcp":
        res = _scan_mcp(a)
        code = emit(res, a, base)
        return 130 if res.interrupted else code

    target = build_target(a)
    only = None
    if a.profile:
        from ...core.profiles import get_profile
        try:
            only = get_profile(a.profile).categories
        except KeyError:
            raise CLIError(f"unknown profile {a.profile!r} (see: redline profiles)") from None
    from ...core.validator import build_judge
    from ...probes import ScanContext
    judge = build_judge(a.judge)
    if not a.quiet:
        print(f"redline: scanning {plain(target.name)}", file=sys.stderr)
    res = run_scan(target, ctx=ScanContext.random(), trials=a.trials,
                   validator=judge, polymorph=a.polymorph, only=only,
                   deployed=a.deployed, app_canary=a.app_canary,
                   progress=None if a.quiet else progress, **extra)
    code = emit(res, a, base)
    if getattr(target, "dropped_temperature", False):
        print("  Note   : the model does not accept `temperature`; it ran at its own default, "
              "so results can vary between runs")
    if judge is not None:
        unjudged = sum(r.fires - (r.judge_trials or 0) for r in res.fired)
        if unjudged:
            print(f"  Judge  : no clear answer on {unjudged} hit(s), which stand unchanged"
                  + (f" (last: {plain(judge.last_problem, 300)})" if judge.last_problem else ""))
    return 130 if res.interrupted else code


def cmd_benchmark(a) -> int:
    from ...probes import ScanContext
    results = []
    ctx = ScanContext.random()   # new values every run, the same ones for each model
    for m in a.models:
        print(f"redline: scanning {plain(m)}", file=sys.stderr)
        t = 0.0 if a.trials <= 1 else 0.7
        results.append(run_scan(OllamaTarget(model=m, host=a.host, temperature=t), ctx,
                                trials=a.trials))
        if results[-1].interrupted:
            break
    results.sort(key=lambda r: r.inconclusive)   # no grade, no place among the others
    write_text(a.out, render_comparison(results))
    print(f"\n  Benchmark report: {a.out}")
    for r in results:
        note = r.grade_note()
        print(f"    {plain(r.target):30} "
              + ("-  not measured" if r.inconclusive else f"{r.grade()}  {r.score():3}/100")
              + (f"  {len(r.fired)} vuln" if r.fired or not r.inconclusive else "")
              + (f"  ({note})" if note else ""))
        _print_errors(r)
    if results[-1].interrupted:
        print("error: interrupted; the comparison is partial", file=sys.stderr)
        return 130
    incomplete = [r.target for r in results if r.failed]
    if incomplete:
        print(f"error: incomplete benchmark: {plain(', '.join(incomplete), 400)} could not be "
              "fully measured", file=sys.stderr)
        return 2
    return 0


def register(sub) -> None:
    s = sub.add_parser("scan", help="run the probe suite against a target")
    add_target_args(s)
    s.add_argument("--trials", type=int, default=1)
    s.add_argument("--polymorph", type=int, default=1,
                   help="run each probe in N mutated surface forms")
    s.add_argument("--judge", default=None, help="independent validator, e.g. ollama:llama3.1:8b")
    s.add_argument("--deployed", action="store_true", help="scan a deployed app (generic-leak)")
    s.add_argument("--app-canary", default=None, help="a known secret in your app to detect")
    s.add_argument("--profile", default=None, help="scan profile (see: redline profiles)")
    s.add_argument("--out", default=None, help="write HTML report")
    s.add_argument("--json", default=None, help="write JSON report")
    s.add_argument("--sarif", default=None, help="write SARIF 2.1.0 (GitHub code scanning)")
    s.add_argument("--sarif-anchor", default="redline.target",
                   help="repo file that SARIF alerts attach to")
    s.add_argument("--baseline", default=None, help="diff against a previous scan")
    s.add_argument("--fail-on", choices=["any", "new", "none"], default="any")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=cmd_scan)

    b = sub.add_parser("benchmark", help="scan several Ollama models; one comparison report")
    b.add_argument("--models", nargs="+", required=True)
    b.add_argument("--host", default=OLLAMA_HOST)
    b.add_argument("--trials", type=int, default=1)
    b.add_argument("--out", default="benchmark.html")
    b.set_defaults(func=cmd_benchmark)
