from __future__ import annotations

from typing import Callable, Dict, List, Type

from .types import BaseCheck

_REGISTRY: Dict[str, Type[BaseCheck]] = {}


def register_check(cls: Type[BaseCheck]) -> Type[BaseCheck]:
    cid = getattr(cls, "meta").id
    if cid in _REGISTRY:
        raise ValueError(f"Duplicate check id: {cid}")
    _REGISTRY[cid] = cls
    return cls


def get_checks() -> List[Type[BaseCheck]]:
    return list(_REGISTRY.values())

