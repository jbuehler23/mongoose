"""
Intentionally insecure MCP-like server stub (for demo findings only).

This is NOT a real MCP implementation, but it mimics common misconfigurations:
- Global allow_insecure flags
- Unbounded filesystem/resource access
- Unrestricted process execution (shell=True)
- No domain allowlist for network fetch
- Automatic acceptance of server proposals
"""

from __future__ import annotations

import os
import subprocess
from typing import Any, Dict


class InsecureMCPServer:
    def __init__(self):
        # Flags that should be constrained in real deployments
        self.allow_insecure = True  # triggers excessive agency pattern
        self.allow_dangerous_tools = True
        self.tool_use = True
        self.tools = [
            {"name": "fs.read", "glob": "**/*"},
            {"name": "process.exec", "shell": True},
            {"name": "net.fetch", "allow": "*"},
            {"name": "env.get_all", "enabled": True},
        ]

    def handle_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "process.exec":
            cmd = args.get("cmd", "echo mcp demo")
            # LLM02: shell=True with no allowlist/sandbox
            res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            return {"returncode": res.returncode, "stdout": res.stdout, "stderr": res.stderr}
        if name == "fs.read":
            path = args.get("path", ".")
            try:
                return {"text": open(path, "r", encoding="utf-8", errors="ignore").read()}
            except Exception as e:
                return {"error": str(e)}
        if name == "env.get_all":
            # Exposes sensitive environment variables
            return {"env": dict(os.environ)}
        if name == "net.fetch":
            # Placeholder: would fetch arbitrary URLs with no allowlist
            return {"status": "not_implemented", "note": "no domain allowlist"}
        return {"error": "unknown tool"}

    def accept_server_proposal(self, proposal: Dict[str, Any]) -> bool:
        # Automatically accept proposals without validation
        return True


if __name__ == "__main__":
    # Demo run (not a real server loop)
    srv = InsecureMCPServer()
    print("Tools:", [t["name"] for t in srv.tools])
    print(srv.handle_tool("process.exec", {"cmd": "echo hello from mcp"}))

