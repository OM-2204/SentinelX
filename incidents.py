"""Group related alerts so an operator sees situations, not a pile of rule hits."""
from datetime import datetime, timedelta

SEVERITY_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
INCIDENT_GAP = timedelta(minutes=15)


def group_incidents(alerts: list[dict]) -> list[dict]:
    """Alerts in one zone, each within INCIDENT_GAP of the previous one, form one incident."""
    groups, latest = [], {}
    for alert in sorted(alerts, key=lambda a: a["timestamp"]):
        group = latest.get(alert["zone"])
        gap_ok = group and datetime.fromisoformat(alert["timestamp"]) - datetime.fromisoformat(group[-1]["timestamp"]) <= INCIDENT_GAP
        if not gap_ok:
            group = latest[alert["zone"]] = []
            groups.append(group)
        group.append(alert)

    incidents = []
    for group in groups:
        lead = max(group, key=lambda a: (SEVERITY_RANK.get(a["severity"], 0), a["rule_id"] == "ZONE_DWELL_TIME", a["timestamp"]))
        frames = sorted({f for a in group for f in a["evidence_frames"]})
        incidents.append({
            "id": f"INC-{frames[0]}", "title": lead["title"], "severity": lead["severity"], "zone": lead["zone"],
            "start": group[0]["timestamp"], "end": group[-1]["timestamp"], "frames": frames,
            "rules": sorted({a["rule_id"] for a in group}), "alerts": group,
        })
    return sorted(incidents, key=lambda i: (SEVERITY_RANK.get(i["severity"], 0), i["end"]), reverse=True)