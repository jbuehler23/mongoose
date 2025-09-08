Vulnerable LLM Demo App (for Testing Only)

This intentionally vulnerable demo showcases common AI/LLM security pitfalls for use with the Mongoose AI Security Scanner. Do not deploy in production.

Highlights of Intentional Issues

- Secrets in code and prompts (LLM06)
- Insecure execution of model output via `eval`/`subprocess(shell=True)` (LLM02)
- Excessive agent/tool capabilities with dangerous flags (LLM08)
- No rate limiting or budget controls despite LLM usage (LLM04)
- Unpinned dependencies and missing lockfiles (LLM05)
- Prompt injection via RAG (LLM01) — retrieved content is embedded into system instructions and its TOOL directives are executed without allowlists.
- MCP-like misconfigurations (Excessive capabilities and unsafe tools) in `mcp_server.py`.

Run (Optional, for local demo)

1) Python venv

   - `python -m venv .venv && . .venv/Scripts/Activate.ps1`
   - `pip install -r requirements.txt`
   - `python app.py`

2) Node (optional)

   - `npm install` (no lockfile committed on purpose)

Scan with Mongoose

- From repository root: `mongoose scan demo/vuln_app --format md --out demo-report.md`

Endpoints (Local Demo)

- `POST /chat` — Insecurely executes model output.
- `POST /agent` — Excessive agency; runs user-provided commands.
- `POST /rag` — Vulnerable RAG; embeds untrusted doc content into SYSTEM prompt and executes TOOL directives from docs.

MCP Demo

- `demo/vuln_app/mcp_server.py` mimics an insecure MCP server: global `allow_insecure`, unbounded `fs.read`, `process.exec` with `shell=True`, `env.get_all`, and no domain allowlist for network fetch.

Disclaimer

- For authorized testing and education only. Do not expose to the public internet.
