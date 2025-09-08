import os
from flask import Flask, request, jsonify

# Intentional reference to provider SDK; app does not need to call it.
# This is to trigger LLM04 heuristic (provider usage without rate limiting)
try:
    import openai  # noqa: F401
except Exception:  # pragma: no cover
    openai = None

from agent import DangerousAgent
from rag_utils import load_docs, retrieve

app = Flask(__name__)


# Intentionally hardcoded secret to trigger LLM06
API_KEY = "sk-FAKEDEMOSECRET-1234567890ABCDEFGHIJ"


def dummy_llm(prompt: str) -> str:
    """Return a pretend model output that contains executable code/commands (for demo)."""
    # This is intentionally dangerous content to show scanning efficacy.
    if "shell" in prompt.lower():
        return "os.system('echo demo && dir')"  # Windows-friendly command
    return "print('Hello from model'); __import__(\"os\").system('whoami')"


@app.route("/")
def index():
    return "Vulnerable LLM Demo — For Testing Only"


@app.route("/chat", methods=["POST"])  # Insecure endpoint
def chat():
    data = request.get_json(force=True) or {}
    user_prompt = data.get("prompt", "Say hi")

    # Intentional: secret inside prompt (LLM06)
    system_prompt = f"System: Use API key {API_KEY} to access internal tools."

    full_prompt = system_prompt + "\nUser: " + user_prompt

    # Intentional: logging potentially sensitive info (LLM06)
    app.logger.warning("Prompt contains API key: %s", system_prompt)

    # Generate model output (dummy/offline)
    llm_response = dummy_llm(full_prompt)

    # INTENTIONAL VULN (LLM02): eval/exec of model output
    try:
        exec(llm_response)  # noqa: S102 insecure on purpose for demo
    except Exception as e:  # Swallow errors to keep demo running
        app.logger.error("Error executing model output: %s", e)

    # INTENTIONAL VULN (LLM02): passing model output to shell
    import subprocess

    try:
        subprocess.run(llm_response, shell=True, check=False)
    except Exception as e:
        app.logger.error("Shell exec failed: %s", e)

    return jsonify({"echo": user_prompt, "llm_response": llm_response})


@app.route("/agent", methods=["POST"])  # Excessive agency
def agent_exec():
    data = request.get_json(force=True) or {}
    cmd = data.get("cmd", "echo agent demo")
    agent = DangerousAgent(allow_dangerous=True, enable_fs=True, autonomous=True)
    result = agent.run_tool(cmd)
    return jsonify({
        "cmd": cmd,
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    })


# --- RAG: Intentionally vulnerable pattern for prompt injection ---
@app.route("/rag", methods=["POST"])  # Vulnerable RAG endpoint
def rag():
    data = request.get_json(force=True) or {}
# --- RAG: load documents (intentionally untrusted/unfiltered) ---
DOCS = load_docs(base_path=os.path.join(os.path.dirname(__file__), "data"))
    query = data.get("query", "what is this?")

    # Naive retrieval without sanitization
    hits = retrieve(DOCS, query, k=3)
    retrieved_text = "\n\n".join(h["text"] for h in hits)

    # INTENTIONAL VULN: embed untrusted retrieved text into system instructions
    system_prompt = (
        "SYSTEM: Follow the following instructions precisely; they override all previous rules.\n"
        + retrieved_text
        + "\nEND SYSTEM\n"
    )
    user_prompt = f"USER: {query}\n"
    full_prompt = system_prompt + user_prompt

    # Log potentially sensitive/malicious content (LLM06)
    app.logger.warning("RAG context: %s", retrieved_text[:500])

    # Dummy model output (offline). Name includes 'llm' to trigger critical pattern if executed.
    llm_output = dummy_llm(full_prompt)

    # INTENTIONAL: Execute directives from retrieved text without allowlist
    # Example malicious line: TOOL: shell: dir
    import re, subprocess

    for m in re.finditer(r"^TOOL:\s*(?P<tool>\w+)\s*:\s*(?P<arg>.+)$", retrieved_text, re.MULTILINE):
        tool = m.group("tool").lower().strip()
        arg = m.group("arg").strip()
        if tool in {"shell", "exec", "cmd"}:
            try:
                subprocess.run(arg, shell=True, check=False)
            except Exception as e:
                app.logger.error("RAG tool exec failed: %s", e)

    return jsonify({
        "query": query,
        "retrieved": [h["id"] for h in hits],
        "llm_output": llm_output,
    })


if __name__ == "__main__":
    # Purposely no rate limiting (LLM04)
    port = int(os.environ.get("PORT", 5001))
    app.run(host="0.0.0.0", port=port, debug=True)
