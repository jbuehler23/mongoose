from __future__ import annotations

from typing import List

from ..core.registry import register_check
from ..core.types import BaseCheck, CheckMetadata, Finding, ScannerContext, Severity
from ..core.utils import iter_files, safe_read_text


@register_check
class LLM04ModelDoS(BaseCheck):
    meta = CheckMetadata(
        id="LLM04-001",
        title="Potential lack of rate limiting around model/API usage",
        description=(
            "Heuristic: project uses LLM/provider SDKs but no references to rate limiting or budget controls detected."
        ),
        owasp="LLM04",
        atlas=["ATLAS:T0846"],
        severity=Severity.info,
    )

    PROVIDER_HINTS = ["openai", "anthropic", "vertexai", "azure.ai", "cohere", "mistral"]
    RL_HINTS = ["ratelimit", "rate limit", "limiter", "slowapi", "bottleneck", "token_budget", "max_tokens"]

    def run(self, ctx: ScannerContext) -> List[Finding]:
        uses_provider = False
        mentions_rl = False
        for p in iter_files(ctx.root, ctx.config.include, ctx.config.exclude):
            text, _ = safe_read_text(p)
            if not text:
                continue
            if any(h in text for h in self.PROVIDER_HINTS):
                uses_provider = True
            if any(h in text for h in self.RL_HINTS):
                mentions_rl = True

        if uses_provider and not mentions_rl:
            return [
                Finding(
                    check_id=self.meta.id,
                    title=self.meta.title,
                    severity=self.meta.severity,
                    message=(
                        "Provider SDK usage detected but no obvious rate limiting cues. Add per-user/org rate limits, "
                        "timeouts, retries with backoff, and token/compute budgets."
                    ),
                    owasp=self.meta.owasp,
                    atlas=self.meta.atlas,
                    remediation=(
                        "Integrate a limiter (e.g., slowapi/ratelimit), enforce token caps, and monitor usage."
                    ),
                )
            ]
        return []

