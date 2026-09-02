"""
A small, hand-curated, deliberately conservative MITRE ATT&CK mapping.

This is NOT a model output and NOT ground truth - it is a lookup table from
this project's attack_type labels to a *potential* ATT&CK technique, written
by a person, only for classes where the correspondence is well-established
in public threat intelligence writeups. Every entry carries a one-line
`reason` so the mapping is auditable instead of asserted, and the frontend
labels every one of these "Potential mapping", never "MITRE technique".

Attack types deliberately left OUT of this table (Bot, Heartbleed,
Infiltration) don't have one clean, defensible single-technique mapping -
each could correspond to several different ATT&CK techniques depending on
what actually happened on the wire, which this project's flow-level
features can't distinguish. Forcing a mapping there would be exactly the
kind of "blindly map every ML class to a technique" this project explicitly
avoids; lookup_mitre() returns None for them instead.
"""
from __future__ import annotations

MITRE_MAP: dict[str, dict[str, str]] = {
    "PortScan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "reason": "Repeated connection attempts across ports/hosts is the behavioural signature ATT&CK documents for T1046.",
    },
    "DDoS": {
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "tactic": "Impact",
        "reason": "High-volume distributed traffic aimed at exhausting a target's network capacity matches T1498.",
    },
    "DoS Hulk": {
        "technique_id": "T1499",
        "technique_name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "reason": "Single-source HTTP flood aimed at exhausting one endpoint's request-handling capacity matches T1499.",
    },
    "DoS GoldenEye": {
        "technique_id": "T1499",
        "technique_name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "reason": "HTTP-layer flood tool targeting a specific endpoint's request-handling capacity.",
    },
    "DoS Slowhttptest": {
        "technique_id": "T1499",
        "technique_name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "reason": "Slow-rate HTTP exhaustion attack against a single endpoint's connection pool.",
    },
    "DoS slowloris": {
        "technique_id": "T1499",
        "technique_name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "reason": "Keeps many connections open to exhaust a web server's connection pool.",
    },
    "FTP-Patator": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "reason": "Repeated FTP login attempts is a textbook credential brute-force pattern.",
    },
    "SSH-Patator": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "reason": "Repeated SSH login attempts is a textbook credential brute-force pattern.",
    },
    "Web Attack - Brute Force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "reason": "Repeated web-application login attempts against a single endpoint.",
    },
    "Web Attack - Sql Injection": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "reason": "Malicious input aimed at a public-facing web application's database layer.",
    },
    "Web Attack - XSS": {
        "technique_id": "T1189",
        "technique_name": "Drive-by Compromise",
        "tactic": "Initial Access",
        "reason": "Injected script content served back to a victim's browser through a vulnerable web app.",
    },
}


def lookup_mitre(attack_type: str) -> dict[str, str] | None:
    return MITRE_MAP.get(attack_type)
