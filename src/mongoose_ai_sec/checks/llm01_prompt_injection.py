from __future__ import annotations

from typing import List

from ..core.registry import register_check
from ..core.types import BaseCheck, CheckMetadata, Finding, ScannerContext, Severity
from ..core.utils import grep_lines, safe_read_text, iter_files


@register_check
class LLM01UntrustedContextInSystemPrompt(BaseCheck):
    meta = CheckMetadata(
        id="LLM01-001",
        title="Untrusted retrieval embedded into system prompt",
        description=(
            "Detects likely RAG patterns where retrieved context is merged into system-level instructions, "
            "enabling prompt injection. Treat retrieved content as untrusted user input and avoid placing it in SYSTEM prompts."
        ),
        owasp="LLM01",
        atlas=["ATLAS:T0867"],
        severity=Severity.high,
    )

    # Heuristic identifiers commonly used for retrieved context
    CTX_IDENTIFIERS = [
        r"retriev",  # retrieved, retrieve, retrieval
        r"context",
        r"docs?",  # doc, docs
        r"chunks?",
        r"passages?",
        r"knowledge",
        r"search(_|)results?",
        r"rag",
        r"corpus",
    ]

    def run(self, ctx: ScannerContext) -> List[Finding]:
        findings: List[Finding] = []
        for p in iter_files(ctx.root, ctx.config.include, ctx.config.exclude):
            text, _ = safe_read_text(p)
            if not text:
                continue

            # Only consider files that build prompts
            if "prompt" not in text and "SYSTEM" not in text and "system_prompt" not in text:
                continue

            # Pattern A: system_prompt assignment concatenates retrieved/context variables
            import re
            id_union = "|".join(self.CTX_IDENTIFIERS)
            pat_a = re.compile(rf"(?i)system[_\s]*prompt\s*=.*({id_union})")
            for i, line in enumerate(text.splitlines(), start=1):
                if pat_a.search(line):
                    findings.append(
                        Finding(
                            check_id=self.meta.id,
                            title=self.meta.title,
                            severity=self.meta.severity,
                            message=(
                                "Detected retrieved/context variable used directly in system_prompt. "
                                "Move retrieved content to user messages, sanitize/annotate, and add instruction separators."
                            ),
                            file=str(p),
                            line=i,
                            owasp=self.meta.owasp,
                            atlas=self.meta.atlas,
                            remediation=(
                                "Do not place untrusted retrieval into SYSTEM prompts. Use content filters, "
                                "quote blocks, and constrained templates (e.g., 'Context:'), or structured tool use."
                            ),
                        )
                    )

            # Pattern B: explicit SYSTEM preface concatenated with context variable
            pat_b = re.compile(rf"(?i)SYSTEM\s*:.*({id_union})|SYSTEM.*\+\s*({id_union})")
            for i, line in enumerate(text.splitlines(), start=1):
                if pat_b.search(line):
                    findings.append(
                        Finding(
                            check_id=self.meta.id,
                            title=self.meta.title,
                            severity=Severity.high,
                            message=(
                                "SYSTEM preface combined with untrusted retrieval. This can allow injected instructions "
                                "to override model behavior."
                            ),
                            file=str(p),
                            line=i,
                            owasp=self.meta.owasp,
                            atlas=self.meta.atlas,
                            remediation=(
                                "Keep SYSTEM instructions static. Place retrieval in user content with strict delimiters and anti-prompt-injection filters."
                            ),
                        )
                    )
        return findings


@register_check
class LLM01ExecutableDirectivesFromRetrieval(BaseCheck):
    meta = CheckMetadata(
        id="LLM01-002",
        title="Executable directives parsed from retrieved content",
        description=(
            "Detects code that parses directive-like patterns (e.g., 'TOOL: shell: ...') from retrieved context and executes them, "
            "enabling prompt injection to trigger tool/command execution."
        ),
        owasp="LLM01",
        atlas=["ATLAS:T0867", "ATLAS:T0852"],
        severity=Severity.critical,
    )

    def run(self, ctx: ScannerContext) -> List[Finding]:
        findings: List[Finding] = []
        for p in iter_files(ctx.root, ctx.config.include, ctx.config.exclude):
            text, _ = safe_read_text(p)
            if not text:
                continue
            if "TOOL:" not in text and "finditer" not in text and "subprocess" not in text and "os.system" not in text:
                continue

            # We look for: parsing TOOL: lines and subsequently executing with shell/exec
            import re
            has_parse = re.search(r"re\.(finditer|search)\(.*TOOL\s*:\s*", text)
            # Exec patterns
            exec_lines = list(grep_lines(text, r"subprocess\.(run|Popen|call).*shell\s*=\s*True|os\.system\("))
            if has_parse and exec_lines:
                # Report on each execution site
                for i, line in exec_lines:
                    findings.append(
                        Finding(
                            check_id=self.meta.id,
                            title=self.meta.title,
                            severity=self.meta.severity,
                            message=(
                                "Executable directives parsed from retrieved context and executed. "
                                "This is a classic prompt injection pathway. Use strict allowlists and reject embedded commands."
                            ),
                            file=str(p),
                            line=i,
                            owasp=self.meta.owasp,
                            atlas=self.meta.atlas,
                            remediation=(
                                "Do not execute commands from retrieved content. Parse into a constrained schema, map to "
                                "an allowlisted set of tools with approvals/sandboxing, and strip directive tokens (e.g., 'TOOL:')."
                            ),
                        )
                    )
        return findings

