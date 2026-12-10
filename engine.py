"""SentinelX: evidence-first drone security analysis engine.

The assignment permits simulated video frames represented as text. This module
turns those observations plus telemetry into structured, queryable events.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
from datetime import datetime, time
from typing import Any
import re

VEHICLE_WORDS = {"truck": "truck", "car": "car", "vehicle": "vehicle", "sedan": "car", "van": "van", "suv": "SUV", "ford f150": "truck", "pickup": "truck"}
PERSON_WORDS = ("person", "persons", "people", "man", "men", "woman", "women", "worker", "workers",
                "individual", "individuals", "guard", "guards", "pedestrian", "pedestrians")
LOITER_GAP_MINUTES = 10  # a longer silence in a zone starts a new dwell sequence
COLORS = ("blue", "white", "black", "red", "silver", "grey", "gray", "green", "yellow")

@dataclass
class FrameInput:
    frame_id: str
    timestamp: str
    description: str
    zone: str
    latitude: float
    longitude: float
    altitude_m: float
    drone_status: str = "DOCKED"

@dataclass
class Observation:
    frame_id: str
    timestamp: str
    description: str
    zone: str
    latitude: float
    longitude: float
    altitude_m: float
    object_type: str
    object_label: str
    color: str
    activity: str
    entity_key: str
    confidence: float

@dataclass
class Alert:
    alert_id: str
    timestamp: str
    severity: str
    title: str
    explanation: str
    zone: str
    evidence_frames: list[str]
    rule_id: str


def _normalise(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def parse_observation(frame: FrameInput) -> Observation:
    """Extract a conservative structured observation from a simulated caption."""
    s = _normalise(frame.description)
    obj_type = "unknown"
    label = "unclassified object"
    color = next((c for c in COLORS if re.search(rf"\b{c}\b", s)), "unknown")
    if any(re.search(rf"\b{w}\b", s) for w in PERSON_WORDS):
        obj_type, label = "person", "person"
    else:
        for word, canonical in VEHICLE_WORDS.items():
            if re.search(rf"\b{re.escape(word)}s?\b", s):
                obj_type, label = "vehicle", canonical
                break
    # Preserve explicitly supplied make/model tokens without hallucinating details.
    if obj_type == "vehicle":
        for candidate, name in (("ford f150", "Ford F150 truck"), ("ford", "Ford"), ("toyota", "Toyota"),
                                ("honda", "Honda"), ("tesla", "Tesla"), ("pickup", "pickup truck")):
            if candidate in s:
                label = name if label in name else f"{name} {label}"
                break
    activity = "present"
    activity_patterns = [  # first match wins, so urgent cues come first
        (r"\b(run|runs|running|chasing|chase|fight|fighting|fall|fallen|climbing)\b", "urgent_activity"),
        (r"\b(enters?|entering|entered|arriv\w*)\b", "entry"),
        (r"\b(exit\w*|leaving|depart\w*)\b", "exit"),
        (r"\bapproach\w*\b", "approach"),
        (r"\b(park|parked|stationary)\b", "parked"),
        (r"\b(walk\w*|stand\w*|wait\w*|loiter\w*)\b", "stationary_or_walking"),
    ]
    for pattern, value in activity_patterns:
        if re.search(pattern, s):
            activity = value
            break
    # A stable demo identity is derived only from explicit observable attributes.
    identity_bits = [obj_type, label, color, frame.zone.lower()]
    entity_key = "-".join(re.sub(r"[^a-z0-9]+", "", x) for x in identity_bits)
    confidence = 0.92 if obj_type != "unknown" else 0.35
    if color == "unknown" and obj_type != "unknown":
        confidence -= 0.08
    return Observation(frame.frame_id, frame.timestamp, frame.description, frame.zone,
                       frame.latitude, frame.longitude, frame.altitude_m, obj_type,
                       label, color, activity, entity_key, confidence)


def evaluate_alerts(observations: list[Observation], loiter_minutes: int = 5,
                    restricted_zones: set[str] | None = None) -> list[Alert]:
    """Generate deterministic alerts with auditable evidence frame IDs."""
    restricted_zones = {z.lower() for z in (restricted_zones or {"restricted yard", "fuel storage"})}
    alerts: list[Alert] = []
    ordered = sorted(observations, key=lambda x: x.timestamp)
    for o in ordered:
        dt = datetime.fromisoformat(o.timestamp)
        if o.object_type == "person" and o.zone.lower() in restricted_zones:
            alerts.append(Alert(f"ALT-{o.frame_id}-ZONE", o.timestamp, "HIGH",
                "Person observed in a restricted zone",
                f"A person was described in '{o.zone}'. This is a restricted-zone policy match; verify the frame before escalation.",
                o.zone, [o.frame_id], "RESTRICTED_ZONE_PERSON"))
        if o.object_type == "person" and (dt.hour >= 22 or dt.hour < 5) and any(w in _normalise(o.description) for w in ("standing", "waiting", "loitering", "loiter")):
            alerts.append(Alert(f"ALT-{o.frame_id}-NIGHT", o.timestamp, "HIGH",
                f"Person loitering at {o.zone}",
                "A person was described as standing, waiting or loitering during the configured night window (22:00–05:00). This is a review alert, not proof of malicious intent.",
                o.zone, [o.frame_id], "NIGHT_ACTIVITY"))
        if o.object_type == "vehicle" and (dt.hour >= 22 or dt.hour < 5) and o.activity in ("entry", "approach"):
            alerts.append(Alert(f"ALT-{o.frame_id}-VEHICLE", o.timestamp, "MEDIUM",
                f"Vehicle at {o.zone} during night hours",
                "A vehicle was described approaching or entering between 22:00 and 05:00. Check it against expected deliveries.",
                o.zone, [o.frame_id], "NIGHT_VEHICLE"))
        if o.altitude_m > 120:
            alerts.append(Alert(f"ALT-{o.frame_id}-ALT", o.timestamp, "HIGH",
                "Drone altitude limit exceeded",
                f"Telemetry reports {o.altitude_m:.1f} m, above the configured 120 m prototype limit.",
                o.zone, [o.frame_id], "ALTITUDE_LIMIT"))
        if o.activity == "urgent_activity":
            alerts.append(Alert(f"ALT-{o.frame_id}-URGENT", o.timestamp, "MEDIUM",
                "Potential urgent activity detected",
                "The frame description contains an urgent-activity cue. Human review is recommended.",
                o.zone, [o.frame_id], "URGENT_ACTIVITY_CUE"))

    # Cross-frame loitering: repeated person observations in same zone over duration.
    people_by_zone: dict[str, list[Observation]] = {}
    for o in ordered:
        if o.object_type == "person":
            people_by_zone.setdefault(o.zone.lower(), []).append(o)
    for items in people_by_zone.values():
        sequences = [[items[0]]]
        for previous, current in zip(items, items[1:]):
            gap = datetime.fromisoformat(current.timestamp) - datetime.fromisoformat(previous.timestamp)
            if gap.total_seconds() > LOITER_GAP_MINUTES * 60:
                sequences.append([])
            sequences[-1].append(current)
        for sequence in sequences:
            start = datetime.fromisoformat(sequence[0].timestamp)
            end = datetime.fromisoformat(sequence[-1].timestamp)
            duration = (end - start).total_seconds() / 60
            if len(sequence) >= 2 and duration >= loiter_minutes:
                frames = [x.frame_id for x in sequence]
                last = sequence[-1]
                alerts.append(Alert(f"ALT-LOITER-{frames[0]}", last.timestamp,
                    "HIGH", "Possible prolonged loitering",
                    f"Person observations were recorded in '{last.zone}' across {duration:.0f} minutes ({len(frames)} observations). This prototype correlates zone and time; it cannot prove the same physical person without visual tracking.",
                    last.zone, frames, "ZONE_DWELL_TIME"))
    # De-duplicate exact IDs and keep stable order.
    unique = {a.alert_id: a for a in alerts}
    return sorted(unique.values(), key=lambda a: a.timestamp, reverse=True)


def incident_timeline(alert: Alert, observations: list[Observation], window_minutes: int = 15) -> list[dict[str, Any]]:
    """Return surrounding observations for a compact incident reconstruction."""
    alert_time = datetime.fromisoformat(alert.timestamp)
    rows = []
    for o in observations:
        dt = datetime.fromisoformat(o.timestamp)
        if abs((dt - alert_time).total_seconds()) <= window_minutes * 60:
            rows.append({"time": o.timestamp, "frame": o.frame_id, "zone": o.zone,
                         "object": o.object_label, "activity": o.activity,
                         "description": o.description})
    return sorted(rows, key=lambda r: r["time"])


def parse_frame_dict(row: dict[str, Any]) -> FrameInput:
    # Reject bad timestamps before anything is stored; keep one sortable, timezone-free format.
    stamp = datetime.fromisoformat(str(row["timestamp"]).strip().replace("Z", "+00:00"))
    return FrameInput(frame_id=str(row["frame_id"]), timestamp=stamp.replace(tzinfo=None).isoformat(),
        description=str(row["description"]), zone=str(row.get("zone", "Unknown")),
        latitude=float(row.get("latitude", 20.2961)), longitude=float(row.get("longitude", 85.8245)),
        altitude_m=float(row.get("altitude_m", 35)), drone_status=str(row.get("drone_status", "DOCKED")))