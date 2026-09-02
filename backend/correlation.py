"""
Deterministic incident correlation.

The CICIDS2017 CSVs this project trains and scans against (the CICFlowMeter
"MachineLearningCVE" export) have no Source IP, Destination IP, or per-flow
timestamp column - the files start at "Destination Port" and end at "Label".
See README "Known limitations". So the "same source host, same time window"
correlation a real SOC tool would use is genuinely not available here
without a different CICIDS export or PCAP-derived flows (both noted as
future work) - and this project does not fake it with invented IPs or
timestamps.

What IS available and genuinely informative: attack_type (the classifier's
call) and Destination Port (a real feature column, present on every row).
Alerts from the same scan that share both are grouped into one Incident -
e.g. twelve PortScan alerts all aimed at port 445 becomes one "PortScan
activity toward port 445" incident instead of twelve separate rows. This is
plain deterministic grouping, described that way everywhere it's surfaced -
never as behavioural analytics or host tracking.
"""
from __future__ import annotations

from collections import defaultdict

from backend.mitre import lookup_mitre

SEVERITY_RANK = {"None": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
RANK_SEVERITY = {v: k for k, v in SEVERITY_RANK.items()}

# An incident backed by a lot of alerts is worth escalating even if any one
# alert is individually only Medium - twenty separate Medium PortScan alerts
# against the same port is a more convincing scan than two of them. This is
# the only factor beyond "worst alert severity in the group" that bumps
# incident severity, and it is exactly this, nothing hidden: both the
# severity and the alert_count that produced it are visible on the incident.
ALERT_COUNT_ESCALATION_THRESHOLD = 5


def incident_severity(alert_severities: list[str]) -> str:
    """Incident severity = the worst alert severity in the group, escalated
    by one level if the group has >= ALERT_COUNT_ESCALATION_THRESHOLD
    alerts (capped at Critical)."""
    if not alert_severities:
        return "None"
    worst_rank = max(SEVERITY_RANK.get(s, 0) for s in alert_severities)
    if len(alert_severities) >= ALERT_COUNT_ESCALATION_THRESHOLD:
        worst_rank = min(worst_rank + 1, SEVERITY_RANK["Critical"])
    return RANK_SEVERITY[worst_rank]


def correlate_alerts(alerts: list[dict]) -> list[dict]:
    """
    Group a scan's alerts by (attack_type, destination_port) and return one
    incident dict per group, most severe / largest group first.

    Each input alert dict must have: attack_type, severity, confidence,
    anomaly_score, destination_port. Extra keys are ignored, and the
    original alert dicts are returned back under "_alerts" so the caller can
    attach each one's incident_id after the Incident row is created.
    """
    groups: dict[tuple[str, int | None], list[dict]] = defaultdict(list)
    for alert in alerts:
        key = (alert["attack_type"], alert.get("destination_port"))
        groups[key].append(alert)

    incidents = []
    for (attack_type, dest_port), group in groups.items():
        severities = [a["severity"] for a in group]
        confidences = [a["confidence"] for a in group if a.get("confidence") is not None]
        scores = [a["anomaly_score"] for a in group]
        mitre = lookup_mitre(attack_type)

        port_desc = f"toward port {dest_port}" if dest_port is not None else "(destination port varied)"
        n = len(group)
        title = f"{attack_type} activity {port_desc} ({n} alert{'s' if n != 1 else ''})"

        incidents.append({
            "title": title,
            "attack_type": attack_type,
            "destination_port": dest_port,
            "severity": incident_severity(severities),
            "alert_count": n,
            "confidence_max": max(confidences) if confidences else None,
            "anomaly_score_min": min(scores) if scores else None,
            "mitre_technique": mitre["technique_id"] if mitre else None,
            "mitre_tactic": mitre["tactic"] if mitre else None,
            "mitre_reason": mitre["reason"] if mitre else None,
            "_alerts": group,
        })

    incidents.sort(key=lambda i: (-SEVERITY_RANK.get(i["severity"], 0), -i["alert_count"]))
    return incidents
