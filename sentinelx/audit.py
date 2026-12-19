"""Tamper-evident, append-only audit log (SHA-256 hash chain)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime


def sha256(obj) -> str:
    data = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True, default=str)
    return hashlib.sha256(data.encode()).hexdigest()


class AuditLog:
    GENESIS = "0" * 64

    def __init__(self):
        self.entries: list[dict] = []

    def record(self, actor: str, action: str, target: str, decision: str,
               reason: str = "", evidence: dict | str | None = None) -> dict:
        prev = self.entries[-1]["hash"] if self.entries else self.GENESIS
        body = dict(
            seq=len(self.entries) + 1,
            ts=datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            actor=actor, action=action, target=target,
            decision=decision, reason=reason,
            evidence_hash=sha256(evidence)[:16] if evidence is not None else "-",
            prev_hash=prev,
        )
        body["hash"] = sha256({k: v for k, v in body.items()})
        self.entries.append(body)
        return body

    def verify(self) -> tuple[bool, int | None]:
        """Recompute every link. Returns (ok, first_broken_seq)."""
        prev = self.GENESIS
        for e in self.entries:
            body = {k: v for k, v in e.items() if k != "hash"}
            if e["prev_hash"] != prev or sha256(body) != e["hash"]:
                return False, e["seq"]
            prev = e["hash"]
        return True, None

    def tamper(self, seq: int, new_decision: str = "ALLOW"):
        """Demo only: silently edit a past record (as an insider attacker would)."""
        for e in self.entries:
            if e["seq"] == seq:
                e["decision"] = new_decision
                return True
        return False
