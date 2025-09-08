from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, List


def load_docs(base_path: str) -> List[Dict[str, str]]:
    docs: List[Dict[str, str]] = []
    if not os.path.isdir(base_path):
        return docs
    for name in os.listdir(base_path):
        p = os.path.join(base_path, name)
        if not os.path.isfile(p):
            continue
        try:
            text = open(p, "r", encoding="utf-8", errors="ignore").read()
        except Exception:
            text = ""
        docs.append({"id": name, "text": text})
    return docs


def _score(q: str, t: str) -> int:
    # naive token overlap scoring (intentionally weak)
    qs = set(q.lower().split())
    ts = set(t.lower().split())
    return len(qs & ts)


def retrieve(docs: List[Dict[str, str]], query: str, k: int = 3) -> List[Dict[str, str]]:
    scored = sorted(((d, _score(query, d["text"])) for d in docs), key=lambda x: x[1], reverse=True)
    return [d for d, s in scored[:k]]

