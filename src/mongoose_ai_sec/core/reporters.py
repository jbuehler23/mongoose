from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, List

from jinja2 import Environment, PackageLoader, select_autoescape

from .types import Finding


def as_dict(f: Finding) -> dict:
    return {
        "check_id": f.check_id,
        "title": f.title,
        "severity": f.severity.value,
        "message": f.message,
        "file": f.file,
        "line": f.line,
        "owasp": f.owasp,
        "atlas": f.atlas,
        "remediation": f.remediation,
        "extras": f.extras,
    }


def write_json(findings: Iterable[Finding], out: Path | None) -> str:
    payload = [as_dict(f) for f in findings]
    text = json.dumps(payload, indent=2)
    if out:
        out.write_text(text, encoding="utf-8")
    return text


def write_md(findings: Iterable[Finding], out: Path | None) -> str:
    lines: List[str] = []
    lines.append("# Mongoose AI Security Report")
    for f in findings:
        lines.append(f"\n## [{f.severity.value.upper()}] {f.title} ({f.check_id})")
        loc = f"{f.file}:{f.line}" if f.file else "(no file)"
        lines.append(f"- Location: {loc}")
        if f.owasp:
            lines.append(f"- OWASP: {f.owasp}")
        if f.atlas:
            lines.append(f"- ATLAS: {', '.join(f.atlas)}")
        lines.append(f"- Message: {f.message}")
        if f.remediation:
            lines.append(f"- Remediation: {f.remediation}")
    text = "\n".join(lines) + "\n"
    if out:
        out.write_text(text, encoding="utf-8")
    return text


def write_html(findings: Iterable[Finding], out: Path | None) -> str:
    # Simple self-contained HTML; no external assets
    env = Environment(autoescape=select_autoescape())
    template = env.from_string(
        """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Mongoose AI Security Report</title>
  <style>
    body{font-family:system-ui,Segoe UI,Roboto,Arial,sans-serif;margin:2rem;}
    .f{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}
    .sev{font-weight:700}
    .sev.info{color:#2b6cb0}
    .sev.low{color:#3182ce}
    .sev.medium{color:#d69e2e}
    .sev.high{color:#dd6b20}
    .sev.critical{color:#e53e3e}
    .k{color:#718096}
  </style>
  </head>
  <body>
  <h1>Mongoose AI Security Report</h1>
  {% for f in findings %}
    <div class="f">
      <div><span class="sev {{f.severity}}">[{{f.severity|upper}}]</span> {{f.title}} <span class="k">({{f.check_id}})</span></div>
      <div class="k">Location: {{f.file}}{% if f.line %}:{{f.line}}{% endif %}</div>
      {% if f.owasp %}<div class="k">OWASP: {{f.owasp}}</div>{% endif %}
      {% if f.atlas %}<div class="k">ATLAS: {{f.atlas | join(', ')}}</div>{% endif %}
      <p>{{f.message}}</p>
      {% if f.remediation %}<p><b>Remediation:</b> {{f.remediation}}</p>{% endif %}
    </div>
  {% endfor %}
  </body>
  </html>
        """
    )
    payload = [as_dict(f) for f in findings]
    text = template.render(findings=payload)
    if out:
        out.write_text(text, encoding="utf-8")
    return text

