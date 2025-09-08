from __future__ import annotations

from typing import List

from .types import BaseCheck, Finding, ScannerContext, Severity


SEVERITY_ORDER = [Severity.info, Severity.low, Severity.medium, Severity.high, Severity.critical]


def meets_threshold(finding: Finding, threshold: Severity) -> bool:
    return SEVERITY_ORDER.index(finding.severity) >= SEVERITY_ORDER.index(threshold)


def run_checks(ctx: ScannerContext, checks: List[BaseCheck]) -> List[Finding]:
    results: List[Finding] = []
    threshold = Severity(ctx.config.severity_threshold)
    ignored = set(ctx.config.ignore_rules)
    for chk in checks:
        for f in chk.run(ctx):
            if f.check_id in ignored:
                continue
            if meets_threshold(f, threshold):
                results.append(f)
    return results

