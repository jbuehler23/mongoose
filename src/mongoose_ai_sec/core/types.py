from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


@dataclass
class CheckMetadata:
    id: str
    title: str
    description: str
    owasp: Optional[str] = None  # e.g., "LLM06"
    atlas: Optional[List[str]] = None  # e.g., ["ATLAS:T0831"]
    severity: Severity = Severity.medium


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    message: str
    file: Optional[str] = None
    line: Optional[int] = None
    owasp: Optional[str] = None
    atlas: Optional[List[str]] = None
    remediation: Optional[str] = None
    extras: Dict[str, Any] = field(default_factory=dict)


class BaseCheck:
    meta: CheckMetadata

    def should_include_file(self, path: str) -> bool:
        return True

    def run(self, ctx: "ScannerContext") -> List[Finding]:  # pragma: no cover
        raise NotImplementedError


@dataclass
class ScannerContext:
    root: str
    config: "ScannerConfig"


