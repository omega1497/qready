from __future__ import annotations

from dataclasses import dataclass, field, asdict


@dataclass
class Finding:
    algorithm: str
    primitive: str
    status: str            # broken | quantum-vulnerable | weakened | quantum-safe
    source: str            # code | config | key-material | certificate | dependency | tls
    location: str          # file path or host:port
    line: int | None = None
    snippet: str = ""
    rule_id: str = ""
    note: str = ""
    key_size: int | None = None
    is_test: bool = False
    priority: int = 0      # filled by risk.py (0-100)
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)
