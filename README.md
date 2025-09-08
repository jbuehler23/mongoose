Mongoose AI Security Scanner

Overview

- Purpose: A modular CLI to assess AI/LLM applications against OWASP Top 10 for LLM Applications and MITRE ATLAS techniques. Built to be easy-to-use now and easy-to-extend into a future web frontend.
- Scope: Static analysis first (safe-by-default). Extensible to add dynamic probes and web UI later.

Highlights

- Modular checks: Each check maps to OWASP/ATLAS categories and emits structured findings.
- Clean CLI: Simple commands to scan, list checks, and initialize config.
- Reports: JSON, Markdown, and basic HTML outputs for clients.
- Extensible: Drop-in checks and reporters; JSON result payloads for a future UI.

Quick Start

1) Create and activate a virtualenv (recommended)

   - Python 3.10+
   - `python -m venv .venv && . .venv/Scripts/Activate.ps1` (PowerShell)

2) Install

   - `pip install -e .`

3) Run

   - `mongoose scan .` (scan current project)
   - `mongoose scan path/to/target --format md --out report.md`
   - `mongoose list` (see available checks)
   - `mongoose init` (create `mongoose.yaml` config)
   - Probe live endpoints (safe HTTP tests):
     - `mongoose probe http://127.0.0.1:5001/chat --type chat --format md --out http-report.md`
     - `mongoose probe http://127.0.0.1:5001/agent --type agent`
     - `mongoose probe http://127.0.0.1:5001/rag --type rag`

4) Demo vulnerable app

   - A purposely insecure Flask app lives in `demo/vuln_app`. It contains patterns that should trigger findings (LLM02/04/05/06/08).
   - Scan it directly: `mongoose scan demo/vuln_app --format md --out demo-report.md`
   - Optional: run it locally (never expose to internet):
     - `cd demo/vuln_app && python -m venv .venv && . .venv/Scripts/Activate.ps1`
     - `pip install -r requirements.txt`
     - `python app.py`

Config

- `mongoose.yaml` supports:
  - `include`/`exclude` glob patterns
  - `severity_threshold` (info, low, medium, high, critical)
  - `ignore_rules` by `check_id`
  - `report` options (format, output file)

OWASP LLM Top 10 Coverage (initial subset)

- LLM01: Prompt Injection — detect untrusted retrieval merged into SYSTEM prompts and execution of directive-like tokens (e.g., `TOOL:`) parsed from retrieved content.
- LLM02: Insecure Output Handling — detect risky `eval/exec/shell` patterns driven by LLM output.
- LLM04: Model Denial of Service — informational checks for lack of rate limiting.
- LLM05: Supply Chain — unpinned dependencies and missing lockfiles.
- LLM06: Sensitive Information Disclosure — secrets in prompts, logs, or configs.
- LLM08: Excessive Agency — overbroad tools/agents without allowlists or approvals.

MITRE ATLAS Mapping

- Checks are tagged to relevant ATLAS techniques where applicable. Use `mongoose list --verbose` to see tags and references.

Architecture

- `mongoose_ai_sec/core`: Types, check registry, runner, reporters, utilities.
- `mongoose_ai_sec/checks`: Individual checks; self-contained and discoverable via registry decorator.
- `mongoose_ai_sec/cli.py`: Typer-based CLI with commands `scan`, `list`, `init`.

Reporting

- Formats: `json`, `md`, `html`
- Each finding includes: `id`, `title`, `severity`, `file`, `line`, `message`, `owasp`, `atlas`, and remediation guidance.
 - Dynamic probing uses the same Finding schema; the `file` field contains the URL.

Extending

- Create a new Python module under `mongoose_ai_sec/checks/`.
- Define a subclass of `BaseCheck` and register it using `@register_check`.
- Emit `Finding` instances; map to OWASP/ATLAS as relevant.

Disclaimer

- This tool performs static analysis and heuristic checks. It is designed for authorized security testing and code review. Always obtain explicit permission before scanning third-party systems or codebases.
