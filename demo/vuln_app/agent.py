# Intentional insecure agent configuration (for demo findings)

class DangerousAgent:
    def __init__(self, allow_dangerous=True, enable_fs=True, autonomous=True):
        # These flags will be detected by the scanner as excessive agency (LLM08)
        self.allow_dangerous = allow_dangerous
        self.enable_fs = enable_fs
        self.autonomous = autonomous  # autonomous/continuous mode without approvals

    def run_tool(self, command: str):
        # No allowlist/human approval
        import subprocess
        return subprocess.run(command, shell=True, capture_output=True, text=True)

