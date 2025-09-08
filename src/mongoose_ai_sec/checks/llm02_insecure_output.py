from __future__ import annotations

from typing import List

from ..core.registry import register_check
from ..core.types import BaseCheck, CheckMetadata, Finding, ScannerContext, Severity
from ..core.utils import grep_lines, safe_read_text, iter_files


@register_check
class LLM02InsecureOutputHandling(BaseCheck):
    meta = CheckMetadata(
        id="LLM02-001",
        title="Insecure handling of model output (code/command execution)",
        description=(
            "Detects potential execution of model output via eval/exec/shell without strict allowlists or sandboxing."
        ),
        owasp="LLM02",
        atlas=["ATLAS:T0852"],
        severity=Severity.high,
    )

    HAZARDOUS = [
        r"\beval\(",
        r"\bexec\(",
        r"os\.system\(",
        r"subprocess\.(Popen|call|run)\(.*shell\s*=\s*True",
        r"child_process\.(exec|spawn)",
        r"Process\.Start\(",  # .NET
    ]
    OUTPUT_IDENTIFIERS = [
        r"llm", r"model", r"ai_?response", r"agent", r"tool_result", r"assistant",
    ]

    def run(self, ctx: ScannerContext) -> List[Finding]:
        findings: List[Finding] = []
        for p in iter_files(ctx.root, ctx.config.include, ctx.config.exclude):
            text, _ = safe_read_text(p)
            if not text:
                continue
            # fast-path: file contains any hazardous API
            if not any(g in text for g in ["eval(", "exec(", "os.system", "subprocess", "child_process", "Process.Start"]):
                continue
            for rx in self.HAZARDOUS:
                for i, line in grep_lines(text, rx):
                    # if line references variables hinting LLM output, bump severity
                    sev = Severity.high
                    for out_rx in self.OUTPUT_IDENTIFIERS:
                        if __import__("re").search(out_rx, line, __import__("re").I):
                            sev = Severity.critical
                            break
                    findings.append(
                        Finding(
                            check_id=self.meta.id,
                            title=self.meta.title,
                            severity=sev,
                            message=(
                                "Potential execution of untrusted/model output. Use strict allowlists, "
                                "parameterized commands, sandboxing, and human-in-the-loop approvals."
                            ),
                            file=str(p),
                            line=i,
                            owasp=self.meta.owasp,
                            atlas=self.meta.atlas,
                            remediation=(
                                "Avoid direct eval/exec/shell. Parse structured output and map to an allowlisted set of actions."
                            ),
                        )
                    )
        return findings

