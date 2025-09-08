from __future__ import annotations

import json
from pathlib import Path
from typing import List

from ..core.registry import register_check
from ..core.types import BaseCheck, CheckMetadata, Finding, ScannerContext, Severity


@register_check
class LLM05SupplyChain(BaseCheck):
    meta = CheckMetadata(
        id="LLM05-001",
        title="Unpinned or weak dependency constraints",
        description="Detects unpinned Python/JS dependencies and missing lockfiles.",
        owasp="LLM05",
        atlas=["ATLAS:T0870"],
        severity=Severity.medium,
    )

    def run(self, ctx: ScannerContext) -> List[Finding]:
        findings: List[Finding] = []
        root = Path(ctx.root)

        # Python: requirements.txt without '==' pins
        req = root / "requirements.txt"
        if req.exists():
            for i, line in enumerate(req.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if "==" not in s and ">=" not in s and "~=" not in s:
                    findings.append(
                        Finding(
                            check_id=self.meta.id,
                            title=self.meta.title,
                            severity=self.meta.severity,
                            message=f"Unpinned Python dependency: {s}",
                            file=str(req),
                            line=i,
                            owasp=self.meta.owasp,
                            atlas=self.meta.atlas,
                            remediation="Pin versions (==) and use hash-checking (pip-tools/poetry lock).",
                        )
                    )

        # JS: package.json with caret/tilde versions; missing lockfile
        pkg = root / "package.json"
        if pkg.exists():
            try:
                data = json.loads(pkg.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                data = {}
            for sec in ("dependencies", "devDependencies"):
                deps = data.get(sec, {}) or {}
                for name, ver in deps.items():
                    if isinstance(ver, str) and (ver.strip().startswith("^") or ver.strip().startswith("~")):
                        findings.append(
                            Finding(
                                check_id=self.meta.id,
                                title=self.meta.title,
                                severity=self.meta.severity,
                                message=f"Unpinned JS dependency {name}: {ver}",
                                file=str(pkg),
                                owasp=self.meta.owasp,
                                atlas=self.meta.atlas,
                                remediation="Use exact versions and commit lockfile (package-lock.json or yarn.lock).",
                            )
                        )
            if not (root / "package-lock.json").exists() and not (root / "yarn.lock").exists():
                findings.append(
                    Finding(
                        check_id=self.meta.id,
                        title=self.meta.title,
                        severity=Severity.low,
                        message="Missing lockfile (package-lock.json or yarn.lock).",
                        file=str(pkg),
                        owasp=self.meta.owasp,
                        atlas=self.meta.atlas,
                        remediation="Commit a lockfile to ensure reproducible installs.",
                    )
                )

        return findings

