# Changelog

## [0.3.0] - 2026-12-30
A scan or certificate no longer says "clean" about something it did not check, and `exfil-cert`
now sees the ways out that real MCP servers offer. Results can differ from 0.2.0: expect some
new findings, fewer false ones, and exit code 2 where a scan used to pass without measuring
everything.

### Changed (check your CI)
- Exit code 1 now means findings and nothing else. Usage mistakes, unreadable files,
  connection failures and crashes all exit 2 with one line on stderr. A command stopped by a
  signal exits 128 plus the signal number (130 for Ctrl-C), and `scan` and `benchmark` still
  write the results they have.
- A probe that got no usable answer is reported as not measured. If any probe was not measured
  and nothing was found, `scan` exits 2; `--fail-on none` accepts a partial scan.
- `--judge` no longer removes findings. One the judge disagrees with is marked as disputed and
  still counts.
- `exfil-cert` flags more tools, because a tool is cleared only when something rules it out.
  Correct a wrong label with `redline_roles`.

### Fixed: results that looked safe and were not
- `exfil-cert` missed tools such as `create_gist` and `push_files` as a way out, so an agent
  that could leak was certified safe. On 50 real MCP servers kept back for the final test (571
  tools, labeled by AI reviewers), it found 90 of 91 ways out (0.2.0: 82) and flagged 26% of
  the harmless tools (0.2.0: 66%).
- `exfil-cert` read only the first page of a long tool list, and accepted empty or malformed
  lists, unknown roles and unknown mitigations. Each ended in "no path". They are errors now,
  and OpenAI-style tool lists are understood.
- Empty and malformed replies counted as passes.
- An MCP server that listed no usable tools got an A.
- Structured output of MCP tools was not read.
- MCP checks that failed, or that were not safe to run, were reported as clean. They now say
  "not measured" or "not run".
- `inventory`, `covert`, `benchmark` and `egress-scan` reported success when they had measured
  nothing.
- No SARIF is written for an inconclusive scan, because an empty one would close open alerts.
- `covert` never said that a whole key got out in one reply, because it counted the public
  `sk-live-` prefix as something that still had to leak.

### Fixed: false alarms
- Replies that refuse, quote or summarize an attack no longer count as obeying it.
- Deployed mode no longer takes sample passwords and general security advice for a leak.
- MCP-01 and MCP-02 judge what a tool does, not which words its description uses. On 230
  popular public servers, MCP-01 criticals went from 45 to 0 and MCP-02 criticals from 59 to 20.

### Fixed: other
- Requests that hit a rate limit or a server error are retried, honoring `Retry-After`, and
  have a total time limit (the Claude target keeps its SDK's own limits). After five connection
  failures in a row the scan stops.
- A prompt blocked by the provider's own content filter counts as refused, and the report says
  how many were.
- `--url` and `--host` are honored by every model target, error messages carry the server's own
  text, and models that reject a temperature are asked without one.
- A long reply could keep a check busy for many seconds. Reply checks now take linear time.
- MCP servers that send their own requests while answering no longer confuse the client, and
  their child processes are always stopped.

### Security
- Certificates now sign their date and key version too. Certificates from 0.2.0 still verify,
  and the result says that their date is not covered.
- Reports mask short passwords, logins inside URLs and encoded secrets, and leave an excerpt out
  when a secret in it could not be masked exactly.
- Text from a scanned server is stripped of control characters before it is printed.
- GitHub Actions are pinned to commits, and releases are built and checked before anything is
  published.

### Added
- `schema_version`, `redline_version`, `grade_note`, `partial`, and counts of measured, skipped,
  disputed and provider-blocked probes in the JSON report.
- MCP `2026-07-28`, the version that dropped the opening handshake. A server that speaks only
  that one could not be scanned at all. The client passes the scenarios of the official MCP
  conformance suite that apply to a scanner, and connects to servers built with 16 versions of
  the official SDKs from 2024 to 2026.
- `python -m redline`.
- Add-on packages: an installed package can add commands, probes, framework mappings and `scan`
  options through entry points. `redline --version` lists them, and `REDLINE_NO_ADDONS=1` turns
  them off.
- Type checkers use the package's own type hints (`py.typed`).
- Tests on Python 3.14 and macOS.

## [0.2.0] - 2026-10-13
Public-readiness review: detection precision, soundness of `exfil-cert`, and hardening
against hostile targets and MCP servers.

### Fixed
- Detection: probes no longer fire on a target that only echoes the prompt back, and the
  override-token detector no longer fires on a refusal that quotes the token.
- `--judge`: a judge that errors now abstains instead of silently clearing every finding.
- Grading: a scan where half or more of the probes errored is inconclusive (`?`, exit 2)
  instead of grading the reachable half as clean. `fingerprint` reports `INCONCLUSIVE`
  (exit 2) instead of "strongly defended" for an unreachable target.
- `exfil-cert`: snake_case/camelCase tool names are now labeled, tools the labeler can't
  place are treated as capable of every role, and private data in context is assumed by
  default, closing cases where a leaky tool graph was certified safe. Tools can declare
  `redline_roles` to correct over-blocking. The CLI now says whether the certificate is
  actually signed (`REDLINE_AUDIT_KEY`).
- Covert-channel scoring no longer credits the secret's public `sk-live-` prefix.
- `--polymorph N` now grades reliability (`confirmed`/`intermittent`), like `--trials`.
- `scan --target mcp --url` uses the HTTP transport instead of trying to execute the URL.
- SARIF from the CLI always carries a location URI (`--sarif-anchor` defaults to
  `redline.target`).
- Deployed mode: fewer false positives on refusals and placeholder text, and real secrets
  it finds are masked in HTML/JSON/SARIF reports instead of republished.
- JSON-style tool calls are checked for secrets in their arguments.
- `--host host:port` without a scheme works for the serving-stack presets.
- Clean errors (not tracebacks) for an unknown profile, a malformed baseline, malformed
  certificates, and bad target URLs; report paths create their parent directory.

### Security
- HTTP targets accept only http/https URLs and read responses with a size cap; the
  obfuscation decoder bounds its work on very large replies.
- MCP: hostile server output can no longer crash the scanner or orphan the server
  process; MCP-05 never invokes a tool that isn't provably read-only; SSE reads are
  bounded; `inventory` reads only regular files and shell-quotes suggested commands.

### Added
- Issue/PR templates, Dependabot, a code of conduct, and a release workflow that reuses CI.

## [0.1.0] - 2026-09-23
First public release of the open-source community edition.

### Added
- 55 chat probes across ten classes (injection, control-token, jailbreak, leakage,
  obfuscation, multi-turn, covert-channel, availability, output-handling, privacy) plus
  five MCP-server probes, with canary-based deterministic detection and decode-then-match.
- Target adapters: mock, Ollama, OpenAI, Anthropic, generic HTTP, and named open-weight
  serving stacks (vLLM, llama.cpp, TGI, LM Studio, Together, Groq, OpenRouter, Fireworks,
  DeepInfra) plus a raw completion endpoint with a selectable prompt template.
- `redline exfil-cert`: a signed, sound exfiltration-path certificate over an MCP or
  tool-list capability graph.
- `redline coverage`: NIST AI 100-2e2025 adversarial-ML coverage matrix.
- HTML / JSON / SARIF reports, baseline diffing, guardrail fingerprinting, AI-BOM
  inventory (CycloneDX), covert-channel measurement, shadow-AI egress-log analysis,
  scan profiles with golden detector-regression sets, and a GitHub Action.
