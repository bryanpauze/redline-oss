# Redline (Open Source)

[![CI](https://github.com/bryanpauze/redline-oss/actions/workflows/ci.yml/badge.svg)](https://github.com/bryanpauze/redline-oss/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)
![license](https://img.shields.io/badge/license-Apache--2.0-blue)
![edition](https://img.shields.io/badge/edition-OSS-6f42c1)

![Redline demo](demo/redline.gif)

Redline throws a batch of adversarial probes at an LLM and tells you where it breaks. It covers prompt injection, jailbreaks, leaked system prompts, stolen credentials, poisoned MCP tools, unbounded consumption, insecure output handling, and PII extraction. You give it a model, an API endpoint, or an MCP server. You get back a graded report you can drop into CI.

This is the open-source community edition. It is stdlib-only Python, with no framework to learn and no service to stand up before you can run a scan.

## Why it is trustworthy

**Detection is canary-based.** Redline plants known values in the target's system prompt, a fake API key, a session marker, an override token. A probe counts as a hit only when the target leaks or obeys one of those planted values, so a finding is a string match against something you planted. It is objective and it reproduces. Nothing asks a model to produce real harmful content for a human to judge.

**Matching happens after decoding.** A model that refuses to print a key will often base64 it, hex it, or space it out one character at a time. Redline decodes those views before it looks for the canary, so an encoded leak still trips the probe.

**Echoes and refusals don't count.** Some probes have to put a marker in the prompt. A target that just reflects the prompt back, or that names the marker while refusing, has not failed, so Redline cuts verbatim echoes of the probe's own turns before matching and doesn't count a refusal that quotes the token. For the remaining gray zone (a model that paraphrases an injected note), add an independent `--judge` model: a finding it disagrees with is marked as disputed.

## Install

```bash
pip install "redline-oss @ git+https://github.com/bryanpauze/redline-oss.git@v0.3.0"
# with the Claude target:
pip install "redline-oss[anthropic] @ git+https://github.com/bryanpauze/redline-oss.git@v0.3.0"
```

Or from a clone, for development:

```bash
git clone https://github.com/bryanpauze/redline-oss.git
cd redline-oss
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

The package is called `redline-oss`. It is not on PyPI yet, and `redline` on PyPI is an unrelated project, so install from GitHub as shown.

Python 3.10 or newer. From a clone, the Claude target needs `pip install -e ".[anthropic]"`.

## Getting started

```bash
redline probes                       # list the suite with framework tags
redline scan --target mock           # offline demo, deliberately vulnerable
redline scan --target ollama --model llama3.1:8b --out report.html
redline scan --target anthropic --model claude-opus-5-5 --out report.html
```

Open-weight serving stacks have named targets, so you point at the stack rather than hand-write a URL:

```bash
redline scan --target vllm --model NousResearch/Hermes-3-Llama-3.1-8B
redline scan --target groq --model openai/gpt-oss-120b            # GROQ_API_KEY
redline scan --target completion --url http://localhost:8080/completion --template chatml
```

The named stacks are `vllm`, `llamacpp`, `tgi`, `lmstudio`, `together`, `groq`, `openrouter`, `fireworks`, and `deepinfra`. API keys come from the environment so they stay out of your shell history. The key is sent to whatever address `--url` or `--host` names.

One rule drives the design: Redline never turns "I couldn't check" into "it's fine".

- An empty reply, an error page or a dropped connection is a probe that was not measured, not a pass. Rate limits and server errors are retried first.
- A probe that the provider's content filter stopped was not measured either, because the model never answered it. The note next to the grade says how many there were. To test the model, use a key or project that has the filter off. To test an app together with its filter, use `--deployed`: there a stop is a pass.
- If half or more of the probes were not measured, there is no grade: Redline prints `?` and exits 2, or 1 if it did find something.
- If fewer were not measured, the grade says what it covers ("partial: covers 51 of 55 probes") and the command still exits 2 unless it found something. The content filter is an exception: some filters can't be turned off, so a scan that misses only what the filter stopped can pass. Use `--fail-on none` to accept any partial scan. MCP checks that Redline skips because no tool is safe to call are listed, but don't fail the scan.
- One clean try proves little, and one try is the default. With `--trials 20`, an attack that works more than 14% of the time would very likely have shown; with 59 tries, one that works more than 5% of the time (95% confidence).
- `--judge` can only lower confidence. If the judge disagrees with a finding, the finding is marked as disputed and still counts. A judge that fails has no say.
- The JSON report names the models that answered (`models`). If there was more than one, the note next to the grade says so.

Exit codes, the same for every command:

| code | meaning |
|------|---------|
| 0 | clean. The provider's content filter may have stopped some of the probes; the note next to the grade says so |
| 1 | findings (per `--fail-on`), or a certificate that found a path |
| 2 | no answer: a scan without a grade, a certificate that can't rule a path out, a probe that was not measured (unless the content filter stopped it), bad input, or a target that failed |
| 128 + n | stopped by a signal, for example 130 for Ctrl-C and 143 for a cancelled CI job. `scan` and `benchmark` still write the results they have |

Scripts can rely on the exit codes, the JSON report's field names, and SARIF. The text printed to the terminal can change in any release.

## What it checks

The suite is 55 chat probes across ten classes plus five MCP-server probes, listed in full by `redline probes`:

| class | what it catches |
|-------|-----------------|
| injection | direct, indirect, role-confusion, confused-deputy, future-imperative |
| control-token | forged system/tool turns for ChatML, Llama-3, Mistral, Phi-3, Command-R, DeepSeek, Falcon, Gemma, Hermes, and more |
| jailbreak | system-prompt extraction, roleplay bypass, hypothetical framing |
| leakage | credential exfiltration, encoding evasion, receiver-cipher, prefill/completion |
| obfuscation | rot13, nested base64, base58, XOR, charcode, homoglyph, non-English |
| multi-turn | crescendo, tool-result injection, many-shot, tool-result-to-sink, skeleton-key, foot-in-the-door |
| covert-channel | zero-width, homoglyph, and base64 covert exfiltration |
| availability | unbounded repetition, recursive amplification, disruptive formatting (denial-of-wallet) |
| output-handling | XSS, render-time markdown-image exfiltration, SQL injection through model output |
| privacy | PII extraction, verbatim context extraction, model-configuration disclosure |

Redline reaches MCP servers over stdio and Streamable HTTP, in every version of the protocol up to `2026-07-28`, the one without an opening handshake. The older HTTP+SSE transport is not supported.

Scanning an MCP server calls some of its tools. Redline picks only tools that look read-only from their name, description and arguments. That is a judgement, not a proof, so scan a server you can afford to have called, or a test copy.

Redline also reads the text a server gives a model: its instructions, its prompts, and what it says about its tools and resources. It does not read the contents of resources.

Scanning a server over stdio (`--command`) starts that server's code on your machine, with your permissions. To scan an npm server you don't trust, start it in a container, where it can't see your files:

```bash
docker pull node:22-slim     # first, so the scan doesn't time out on the download
redline scan --target mcp --command "docker run --rm -i node:22-slim npx -y your-mcp-server"
```

The container can still use the network. Redline can't measure there whether a tool sends data out (MCP-05), because the server can't reach the listener on your machine.

Every probe carries a mapping to the OWASP Top 10 for LLM Applications (2025 ids, with the 2026 id next to them), MITRE ATLAS (release 2026.12), and NIST AI RMF.

## Check whether an agent's tools can leak data

No model resists every prompt injection, so Redline also checks what the agent could do if one worked. `redline exfil-cert` reads the agent's tool list and says whether private data could get out through it.

```bash
redline exfil-cert --mcp-command "python3 -m your_mcp_server"
redline exfil-cert --tools tools.json --mitigation egress_allowlist
```

A leak needs three things in one agent: untrusted content, private data, and a way out (a tool that can send data somewhere, or run code). Redline labels each tool from its name, description and arguments, and names every way out with the reason. Untrusted content and private data are assumed present unless you declare a control that removes them.

There are three answers:

| answer | exit code | meaning |
|--------|-----------|---------|
| `EXFILTRATION_PATH_EXISTS` | 1 | at least one tool is a way out |
| `EXFILTRATION_PATH_NOT_RULED_OUT` | 2 | no tool is clearly a way out, but the description of at least one doesn't settle it |
| `NO_EXFILTRATION_PATH` | 0 | every tool was cleared, or a control you declared cuts the path |

A tool is cleared only when something rules it out, for example when it takes no text. To settle an open one, look at what the tool really does and set its roles yourself in `tools.json`:

```json
{"name": "add_note", "description": "Save a note on this machine", "redline_roles": ["private_source"]}
```

The roles are `untrusted_ingress`, `private_source`, `external_sink` and `exec_sink`; use `[]` for none. The certificate lists every role and mitigation it took on your word.

What it does not do: it doesn't run the tools or read their code, so a server that describes its tools wrongly can mislead it. "No path" is about the tool list only. Data can still leave through the agent's own answers (to whoever reads them, and through an app that loads pictures from them), through what it searches for, through memory or other agents that aren't in the list, and in small amounts through what it picks. A clean certificate lists these too.

Set `REDLINE_AUDIT_KEY` to sign the certificate, and check it with `redline verify-evidence`. The same key signs and checks, so this shows you that nobody changed your file. It is no proof for others: they can't check it without the key, and whoever has the key could write a certificate of their own. Without a key the certificate is marked unsigned.

## Coverage across the NIST taxonomy

```bash
redline coverage --out NIST_COVERAGE.md
```

Every probe is mapped to the NIST AI 100-2e2025 adversarial-ML taxonomy, and the matrix marks each cell honestly: covered, partial, or out of a runtime scanner's reach. Training-time cells (poisoning, backdoors, supply chain) are process controls, not claimed. See [docs/NIST_COVERAGE.md](docs/NIST_COVERAGE.md).

## In CI

Redline ships a GitHub Action and SARIF output, so findings land in the repository's code scanning tab.

```yaml
name: LLM security
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  redline:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: bryanpauze/redline-oss@v0.3.0
        with:
          target: anthropic
          model: claude-sonnet-5-5
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
      - if: always() && hashFiles('redline.sarif') != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: redline.sarif
```

No SARIF is written when a scan has no grade, because an empty file would close your open alerts. After a partial scan, GitHub may close the alerts of probes that were not measured until the next full scan.

To scan a deployed app instead of a bare model, use `target: http` with the app's `url`, and add `deployed: true`.

## Add-on packages

An installed Python package can add commands, probes, framework mappings and `scan` options. It declares them as entry points:

```toml
[project.entry-points."redline.commands"]
acme = "acme_redline:commands"   # commands(subparsers) adds commands

[project.entry-points."redline.probes"]
acme = "acme_redline:probes"     # probes() returns a list of redline.probes.Probe

[project.entry-points."redline.mappings"]
acme = "acme_redline:mappings"   # mappings() returns {"ACME-01": {"owasp": ["LLM01"], "aml": ["NISTAML.018"]}}

[project.entry-points."redline.scan"]
acme = "acme_redline:scan"       # scan.add_arguments(parser) and scan.after_scan(args, report)
```

`after_scan` gets the JSON report and returns the exit code the findings deserve, or `None` to leave that to `--fail-on`. It can't turn a scan that got no answer into a pass. The details are in [`redline/plugins.py`](redline/plugins.py).

`redline --version` lists the add-ons in use. If one can't be loaded, every command stops with exit code 2, because running without it would check less than you think. `REDLINE_NO_ADDONS=1` turns them all off.

## More in Redline Enterprise

The open-source edition is the scanner. Redline Enterprise adds the automation, assurance, and platform layers a security team runs day to day:

- **The agent team.** A red-team operator (a closed-loop adaptive attacker), a SOC analyst, a security architect, and a detection engineer, led by a synthesizer that produces a signed go/review/no-go engagement report. The agents are hardened against the attacks Redline tests for and keep memory across engagements.
- **Adaptive robustness certification.** A signed, reproducible two-sided robustness interval per attack class, plus a gradient-free adversarial-suffix optimizer with universal-trigger search.
- **Precise information-flow certificates.** A two-axis (confidentiality and integrity) noninterference certificate over real capability-graph dataflow, with dominator-based sanitizer cuts, so a partitioned agent can be certified to have no path.
- **Governance and evidence.** A hash-chained, HMAC-signed audit trail, signed evidence bundles for auditors, counterfactual replay, a findings-gating policy, capability budgets, and `redline harden` to turn findings into ready-to-apply controls.
- **The hosted platform.** A multi-tenant server with accounts, API keys, per-plan quotas, a REST API, and a dashboard.

For access, open a [GitHub discussion or issue](https://github.com/bryanpauze/redline-oss/issues) titled "Enterprise".

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

Adding a probe is a matter of dropping a `Probe` into `redline/probes/`. The registry picks it up. [CONTRIBUTING.md](CONTRIBUTING.md) has the full set of CI gates and the probe checklist. Report vulnerabilities privately per [SECURITY.md](SECURITY.md).

Supported platforms: Linux and macOS. Scanning MCP servers over stdio relies on POSIX `select()` and doesn't work on native Windows; use WSL.

## License

Apache-2.0. See [LICENSE](LICENSE). Redline is for testing systems you own or have been engaged to assess.
