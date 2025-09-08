from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import yaml
from pydantic import BaseModel


class ReportConfig(BaseModel):
    format: str = "json"  # json|md|html
    out: Optional[str] = None


class ScannerConfig(BaseModel):
    include: List[str] = ["**/*"]
    exclude: List[str] = [
        "**/.venv/**",
        "**/venv/**",
        "**/__pycache__/**",
        "**/node_modules/**",
        "**/dist/**",
        "**/build/**",
        ".git/**",
    ]
    severity_threshold: str = "info"  # info|low|medium|high|critical
    ignore_rules: List[str] = []  # list of check ids
    report: ReportConfig = ReportConfig()

    @classmethod
    def load(cls, root: str) -> "ScannerConfig":
        cfg_path = Path(root) / "mongoose.yaml"
        if not cfg_path.exists():
            return cls()
        data = yaml.safe_load(cfg_path.read_text()) or {}
        # handle nested report
        if "report" in data and not isinstance(data["report"], dict):
            data["report"] = {"format": str(data["report"]) }
        return cls(**data)

    @classmethod
    def init_file(cls, root: str) -> Path:
        cfg_path = Path(root) / "mongoose.yaml"
        if cfg_path.exists():
            return cfg_path
        sample = {
            "include": ["**/*"],
            "exclude": [
                "**/.venv/**",
                "**/venv/**",
                "**/__pycache__/**",
                "**/node_modules/**",
                "**/dist/**",
                "**/build/**",
                ".git/**",
            ],
            "severity_threshold": "info",
            "ignore_rules": [],
            "report": {"format": "json", "out": "report.json"},
        }
        cfg_path.write_text(yaml.safe_dump(sample, sort_keys=False))
        return cfg_path

