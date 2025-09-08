from __future__ import annotations

from pathlib import Path
from typing import List

from ..core.registry import register_check
from ..core.types import BaseCheck, CheckMetadata, Finding, ScannerContext, Severity
from ..core.utils import find_secrets, grep_lines, safe_read_text


@register_check
class LLM06SensitiveInfoDisclosure(BaseCheck):
    meta = CheckMetadata(
        id="LLM06-001",
        title="Potential sensitive information exposure in prompts/logs",
        description=(
            "Detects likely secrets or sensitive tokens embedded in prompts, logs, or configuration files. "
            "Hardcoded secrets in system prompts and logging statements can leak credentials."
        ),
        owasp="LLM06",
        atlas=["ATLAS:T0877"],
        severity=Severity.high,
    )

    PROMPT_KEYWORDS = ("system_prompt", "prompt", "SYSTEM_PROMPT", "sys_prompt", "instruction")
    LOG_KEYWORDS = ("log", "logger", "logging", "console.log", "print")

    def run(self, ctx: ScannerContext) -> List[Finding]:
        findings: List[Finding] = []
        for p in ctx_files(ctx):
            text, _ = safe_read_text(p)
            if not text:
                continue
            if find_secrets(text):
                findings.append(
                    Finding(
                        check_id=self.meta.id,
                        title=self.meta.title,
                        severity=self.meta.severity,
                        message="Potential secret or token detected in file.",
                        file=str(p),
                        owasp=self.meta.owasp,
                        atlas=self.meta.atlas,
                        remediation=(
                            "Remove secrets from source. Use environment variables or secret managers. "
                            "Avoid logging prompts containing secrets; redact sensitive values."
                        ),
                    )
                )
                continue

            # If a file contains prompt/logging keywords, we scan lines for possible risky content
            if any(k in text for k in self.PROMPT_KEYWORDS + self.LOG_KEYWORDS):
                for i, line in grep_lines(text, r"(?i)(api[_-]?key|token|secret|passwd|password)"):
                    findings.append(
                        Finding(
                            check_id=self.meta.id,
                            title=self.meta.title,
                            severity=Severity.high,
                            message=f"Suspicious sensitive key reference in context: {line.strip()[:200]}",
                            file=str(p),
                            line=i,
                            owasp=self.meta.owasp,
                            atlas=self.meta.atlas,
                            remediation=(
                                "Do not embed secrets in prompts or logs. Redact and inject at runtime via secure stores."
                            ),
                        )
                    )
        return findings


def ctx_files(ctx: ScannerContext):
    from ..core.utils import iter_files

    yield from iter_files(ctx.root, ctx.config.include, ctx.config.exclude)

