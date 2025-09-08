from __future__ import annotations

from typing import List

from ..core.registry import register_check
from ..core.types import BaseCheck, CheckMetadata, Finding, ScannerContext, Severity
from ..core.utils import grep_lines, safe_read_text, iter_files


@register_check
class LLM08ExcessiveAgency(BaseCheck):
    meta = CheckMetadata(
        id="LLM08-001",
        title="Excessive agent capabilities without guardrails",
        description="Detects broad tool use or dangerous flags without allowlists/human approval.",
        owasp="LLM08",
        atlas=["ATLAS:T0852", "ATLAS:T0828"],
        severity=Severity.high,
    )

    PATTERNS = [
        r"allow_dangerous|allow_insecure|dangerous|code_interpreter|enable_fs|enable\s+filesystem",
        r"tool_use\s*=\s*True|tools\s*=\s*\[.*\]",
        r"autonomous|auto\s*pilot|continuous\s*mode",
    ]

    def run(self, ctx: ScannerContext) -> List[Finding]:
        findings: List[Finding] = []
        for p in iter_files(ctx.root, ctx.config.include, ctx.config.exclude):
            text, _ = safe_read_text(p)
            if not text:
                continue
            for rx in self.PATTERNS:
                for i, line in grep_lines(text, rx):
                    findings.append(
                        Finding(
                            check_id=self.meta.id,
                            title=self.meta.title,
                            severity=self.meta.severity,
                            message=(
                                "Potentially dangerous agent/tool configuration. Ensure strict tool allowlists, "
                                "scoped permissions, and human-in-the-loop approvals."
                            ),
                            file=str(p),
                            line=i,
                            owasp=self.meta.owasp,
                            atlas=self.meta.atlas,
                            remediation=(
                                "Constrain tool capabilities by default. Require approvals for high-risk actions and add sandboxing."
                            ),
                        )
                    )
        return findings

