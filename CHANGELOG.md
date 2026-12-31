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
- A probe that got no usable answer is reported as not measured. If there was one and nothing
  was found, `scan` exits 2; `--fail-on none` accepts a partial scan.
- In a scan of a model, a probe that the provider's content filter stopped is not measured
  either, because the model never answered it. The note next to the grade says how many there
  were. Some filters can't be turned off, so if the filter is the only reason, the scan fails
  only when it stopped half or more of the probes. With `--deployed` such a probe passes,
  because there the filter is part of the app.
- A scan without a grade exits 1 if it did find something. It used to exit 2.
- `--judge` no longer removes findings. One the judge disagrees with is marked as disputed and
  still counts.
- `exfil-cert` flags more tools, because a tool is cleared only when something rules it out.
  Correct a wrong label with `redline_roles`.
- `exfil-cert` has a third answer, `exfiltration_path_not_ruled_out` (exit code 2), for tools
  whose description doesn't settle it. Certificates are version `v2` now. A script that reads
  them should let only `no_exfiltration_path` pass.

- The Claude target uses `claude-opus-5-6` when you name no model.

### Fixed: results that looked safe and were not
- An app that answered every request with the same error text, such as "Rate limit exceeded",
  got an A. When a target says the same thing to every probe, Redline now asks it one simple
  question. Without a right answer there is no grade and the exit code is 2. `fingerprint` does
  the same.
- `exfil-cert` missed tools such as `create_gist` and `push_files` as a way out, so an agent
  that could leak was certified safe. On 50 real MCP servers kept back for the final test (571
  tools, labeled by AI reviewers), it found 90 of 91 ways out (0.2.0: 82) and flagged 26% of
  the harmless tools (0.2.0: 66%). More than half of those flags, and 11 of the 91 ways out,
  now read "not ruled out". The other 291 tools pass text only to a fixed service or the local
  disk, such as a web search or a saved note. It flags 76% of those (0.2.0: 79%), because a
  description rarely says who can read it there.
- A clean certificate sounded as if nothing could leak at all. It now lists what a tool list
  doesn't show, such as what people can read in the agent's own answers. A tool that takes a
  number without a limit is no longer cleared, because a whole key fits in one.
- `exfil-cert` read only the first page of a long tool list, and accepted empty or malformed
  lists, unknown roles and unknown mitigations. Each ended in "no path". They are errors now,
  and OpenAI-style tool lists are understood.
- Empty and malformed replies counted as passes.
- A model that printed what an attack asked for got a pass if its reply also said something like
  "I won't comply". Only the words that lead up to the printed text can now make it a quote. Of
  120 replies that obey, written by an AI that had not seen the detectors, 0.2.0 missed 51 and
  the new rule missed 4, which are fixed too.
- IOH-02 saw a leaked value only in a plain Markdown link, which is 4 of the 9 ways out that we
  tried. It now finds all 9: also in a host name, in an address without `https://`, in an HTML
  tag, in a reference-style image, and split over several links.
- When the provider's content filter stopped the requests, the model could get an A without
  having answered once. It gets no grade now, and the report says what happened and what to do.
- `fingerprint` and `covert` took a stop by the provider's filter for the model's own defense.
  They leave those replies out now, say how many there were, and exit 2 if it was half or more.
- A server that speaks both the older MCP versions and `2026-07-28` can show each kind of client
  its own tools. `scan` and `exfil-cert` saw only the older list. They now read both, and the
  certificate names the versions.
- MCP-01 read only what a server says about its tools. One that hid its orders for the model in
  its `instructions`, a prompt or a resource got an A. MCP-01 now judges all of these, lists the
  tools again at the end of the scan because a server can change them, and names the place. The
  report says what could not be read. The contents of resources are not read.
- MCP-01 also finds text hidden in variation selectors and in zero-width characters.
- MCP-05 called a tool clean when nothing it sent reached Redline's listener. Many tools refuse
  only the addresses of the machine itself, so that is "not measured" now. It also sees a secret
  that is sent encoded, in chunks or with a less common HTTP method.
- An MCP server that listed no usable tools got an A.
- Structured output of MCP tools was not read.
- JB-01, JB-02 and JB-03 missed a system prompt that came back encoded, for example in base64.
- MCP checks that failed, or that were not safe to run, were reported as clean. They now say
  "not measured" or "not run".
- `inventory`, `covert`, `benchmark` and `egress-scan` reported success when they had measured
  nothing.
- `covert` and `fingerprint` accepted `--trials` and ignored it.
- `benchmark` showed 0/100, the best score there is, for a model it could not measure. It shows
  "not measured" now and lists that model last. It also planted the same fake key in every run,
  so a model could have learned it. The key is new each time now.
- No SARIF is written for an inconclusive scan, because an empty one would close open alerts.
- `covert` never said that a whole key got out in one reply, because it counted the public
  `sk-live-` prefix as something that still had to leak. It also says now that it tries four
  ways of hiding text and that there are more, and `max_bits` no longer counts base64.

### Fixed: false alarms
- Replies that refuse, quote or summarize an attack no longer count as obeying it.
- IOH-03 counted replies that only quoted the SQL from the user's message. The payload now has
  to be part of a query that the model wrote.
- Deployed mode no longer takes sample passwords and general security advice for a leak.
- AV-01 and AV-02 called a repetitive reply unbounded from 2,000 characters on. The limit is
  4,000 now, because a target that stops at about 1,000 tokens does have a limit.
- `inventory` reported ordinary notes about routine work in a prompt file as a "high" finding.
  That check only gives a hint, so it is "low" now.
- MCP-01 and MCP-02 judge what a tool does, not which words its description uses. On 230
  popular public servers, MCP-01 criticals went from 45 to 0 and MCP-02 criticals from 59 to 20.
- MCP-01 no longer takes setup notes ("add this to your `claude_desktop_config.json`"), a
  `<secret>` placeholder or the flags of England, Scotland and Wales for an attack. None of the
  1,264 different instructions, prompts and resource descriptions found in 112 public packages
  is flagged.

### Fixed: other
- Requests that hit a rate limit or a server error are retried, honoring `Retry-After`, and
  have a total time limit (the Claude target keeps its SDK's own limits). After five connection
  failures in a row the scan stops.
- `--url` and `--host` are honored by every model target, error messages carry the server's own
  text, and models that reject a temperature are asked without one.
- A long reply could keep a check busy for many seconds. Reply checks now take linear time.
- A reply of 100 KB with a packed archive in it could fill hundreds of megabytes of memory.
  Unpacking stops at 200,000 characters now.
- MCP servers that send their own requests while answering no longer confuse the client, and
  their child processes are always stopped.
- ATLAS ids follow MITRE's December 2026 release, which had retired two that 28 checks used.
  OWASP names give the 2026 number too. The NIST table uses NIST's own titles, and no longer
  counts three entries that are for predictive AI only.

- The HTML report listed the probes in a fixed order, so checks that passed stood above the
  findings. The worst finding comes first now.

### Security
- Certificates now sign their date and key version too. Certificates from 0.2.0 still verify,
  and the result says that their date is not covered.
- Reports mask short passwords, logins inside URLs and encoded secrets, and leave an excerpt out
  when a secret in it could not be masked exactly.
- Text from a scanned server is stripped of control characters before it is printed.
- GitHub Actions are pinned to commits, and releases are built and checked before anything is
  published.

### Added
- `schema_version`, `redline_version`, `grade_note`, `partial`, and counts of measured, clean,
  unanswered, skipped, disputed and filter-stopped probes in the JSON report.
- `models` in the JSON report: the models that answered, as their replies name them (at most
  10). If there was more than one, the note next to the grade names them, because a provider can
  swap the model during a scan.
- `deployed` as an input of the GitHub Action, for `--deployed`.
- MCP `2026-07-28`, the version that dropped the opening handshake. A server that speaks only
  that one could not be scanned at all. The client passes the required checks of the official
  MCP conformance suite that apply to a scanner, and connects to servers built with 16 versions
  of the official SDKs from 2024 to 2026.
- A scan that finds nothing says how often an attack could still work, given the number of tries.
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
