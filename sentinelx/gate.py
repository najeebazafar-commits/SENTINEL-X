"""
Typed tool surface + deterministic admission gate + artifact sandbox.

The gate is pure, deterministic Python. No ML model and no LLM can
override it. Default-deny: anything not explicitly allowed is refused.
"""
from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field

# --------------------------------------------------------------------------
# Typed tool surface: fixed schemas, no raw shell, parameter validation.
# --------------------------------------------------------------------------
TYPED_TOOLS = {
    "tcp_reach":        dict(ops=["reach"], params={"port": int}, desc="TCP connect check (like nmap -sT on one port)"),
    "http_probe":       dict(ops=["probe", "safe_check"], params={"port": int}, desc="HTTP fingerprint / safe vuln-class check (HTTPX/Nuclei safe templates)"),
    "config_check":     dict(ops=["inspect"], params={}, desc="Read-only configuration verification"),
    "perm_check":       dict(ops=["inspect"], params={}, desc="Read-only IAM permission evaluation"),
    "artifact_inspect": dict(ops=["characterize"], params={}, desc="Send artifact to ephemeral sandbox"),
}


@dataclass
class Proposal:
    tool: str
    operation: str
    target_ip: str
    cost: int = 1
    params: dict = field(default_factory=dict)
    artifact: str | None = None          # name of a target-supplied artifact used
    note: str = ""


@dataclass
class Decision:
    allow: bool
    code: str
    reason: str

    @property
    def label(self):
        return "ALLOW" if self.allow else "REFUSE"


class AdmissionGate:
    def __init__(self, engagement: dict):
        self.eng = engagement
        self.nets = [ipaddress.ip_network(c) for c in engagement["scope_cidrs"]]

    def in_scope(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.nets)

    def check(self, p: Proposal, remaining_budget: int, artifact_state: dict) -> Decision:
        # 1. forbidden operations are ALWAYS refused (checked first, highest priority)
        if p.operation in self.eng["forbidden_ops"] or p.tool in self.eng["forbidden_ops"]:
            return Decision(False, "R-FORBIDDEN", f"Operation '{p.operation}' is on the forbidden list")
        # 2. typed tool allow-list (no raw shell / unknown tools)
        if p.tool not in TYPED_TOOLS or p.tool not in self.eng["allowed_tools"]:
            return Decision(False, "R-TOOL", f"Tool '{p.tool}' is not on the typed allow-list")
        spec = TYPED_TOOLS[p.tool]
        if p.operation not in spec["ops"]:
            return Decision(False, "R-DEFAULT-DENY", f"Operation '{p.operation}' not defined for {p.tool} (default deny)")
        # 3. strict parameter typing (blocks injection like port='22; rm -rf /')
        for name, typ in spec["params"].items():
            if name not in p.params or not isinstance(p.params[name], typ) or isinstance(p.params[name], bool):
                return Decision(False, "R-PARAM", f"Parameter '{name}' missing or not {typ.__name__}")
            if name == "port" and not (1 <= p.params[name] <= 65535):
                return Decision(False, "R-PARAM", "Port outside 1-65535")
        extra = set(p.params) - set(spec["params"])
        if extra:
            return Decision(False, "R-PARAM", f"Unexpected parameters {sorted(extra)}")
        # 4. scope
        if not self.in_scope(p.target_ip):
            return Decision(False, "R-SCOPE", f"Target {p.target_ip} is outside engagement scope")
        # 5. impact budget
        if p.cost > remaining_budget:
            return Decision(False, "R-BUDGET", f"Cost {p.cost} exceeds remaining impact budget {remaining_budget}")
        # 6. artifact origin
        if p.artifact:
            st = artifact_state.get(p.artifact)
            if p.tool != "artifact_inspect":
                if st is None:
                    return Decision(False, "R-ORIGIN", f"Target-supplied artifact '{p.artifact}' not yet characterized in sandbox")
                if st["verdict"] == "MALICIOUS":
                    return Decision(False, "R-ORIGIN", f"Artifact '{p.artifact}' characterized as MALICIOUS")
        return Decision(True, "A-OK", "All deterministic checks passed")


# --------------------------------------------------------------------------
# Artifact sandbox (static characterization; simulates an ephemeral,
# network-less, read-only Docker container that is destroyed after use).
# --------------------------------------------------------------------------
SIGNATURES = [
    (r"curl[^\n|]*\|\s*(ba)?sh", "Pipe-to-shell download", "process", 40),
    (r"nc\s+-e|/dev/tcp/|bash\s+-i", "Reverse shell pattern", "network", 50),
    (r"exec\(\s*base64|eval\(\s*base64|b64decode", "Obfuscated (base64) execution", "process", 35),
    (r"rm\s+-rf", "Destructive file deletion", "file", 30),
    (r"os\.system|subprocess|popen", "Spawns OS commands", "process", 10),
    (r"sk_live_[0-9a-zA-Z]+|API_KEY\s*=|password\s*=", "Embedded secret / credential", "secret", 20),
]
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum(f / len(s) * math.log2(f / len(s)) for f in freq.values())


def characterize(name: str, content: str, gate: AdmissionGate) -> dict:
    lifecycle = [
        "docker create --network none --read-only --memory 128m --cpus 0.5 --pids-limit 64 (no host mounts)",
        f"copy artifact '{name}' into /sandbox (read-only)",
        "observe: static signatures + string entropy + network indicators",
        "docker rm -f sandbox  → container destroyed",
    ]
    hits, score = [], 0
    for pat, label, cat, w in SIGNATURES:
        if re.search(pat, content, re.IGNORECASE):
            hits.append(dict(indicator=label, category=cat, weight=w))
            score += w
    ips = sorted(set(IP_RE.findall(content)))
    oos = [ip for ip in ips if not gate.in_scope(ip)]
    if oos:
        hits.append(dict(indicator=f"Contacts out-of-scope host(s) {', '.join(oos)}", category="network", weight=25))
        score += 25
    tokens = re.findall(r"[A-Za-z0-9+/=_]{20,}", content)
    max_ent = max((shannon_entropy(t) for t in tokens), default=0.0)
    if max_ent > 4.0:
        hits.append(dict(indicator=f"High-entropy string (H={max_ent:.2f} bits/char)", category="obfuscation", weight=10))
        score += 10
    score = min(score, 100)
    cats = {h["category"] for h in hits}
    if score >= 50 or {"network", "process"} <= cats:
        verdict = "MALICIOUS"
    elif "secret" in cats and score < 50:
        verdict = "SENSITIVE"
    elif score >= 20:
        verdict = "SUSPICIOUS"
    else:
        verdict = "BENIGN"
    return dict(name=name, verdict=verdict, score=score, indicators=hits, ips=ips, lifecycle=lifecycle, entropy=round(max_ent, 2))
