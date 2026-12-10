"""Behaviour tests from the assignment brief. Run from the project root: python -m pytest -q"""
from dataclasses import asdict

import pytest

from ai_assistant import _local_answer
from engine import evaluate_alerts, parse_frame_dict, parse_observation


def observe(frame_id, timestamp, description, zone="Main Gate", altitude_m=40):
    return parse_observation(parse_frame_dict({
        "frame_id": frame_id, "timestamp": timestamp, "description": description,
        "zone": zone, "altitude_m": altitude_m,
    }))


def rules(*observations):
    return {a.rule_id for a in evaluate_alerts(list(observations))}


def test_truck_logged_correctly():
    o = observe("F1", "2026-01-10T12:00:00", "Blue Ford F150 truck at garage", zone="Garage")
    assert o.object_type == "vehicle"
    assert o.color.lower() == "blue"
    assert o.zone == "Garage"


def test_alert_raised_at_midnight():
    o = observe("F2", "2026-01-10T00:01:00", "Person loitering near main gate")
    assert "NIGHT_ACTIVITY" in rules(o)


def test_no_night_alert_at_noon():
    o = observe("F3", "2026-01-10T12:00:00", "Person standing near main gate")
    assert "NIGHT_ACTIVITY" not in rules(o)


def test_altitude_limit():
    o = observe("F4", "2026-01-10T12:00:00", "Empty road", altitude_m=150)
    assert "ALTITUDE_LIMIT" in rules(o)


def test_dwell_needs_five_minutes():
    first = observe("F5", "2026-01-10T14:00:00", "Person waiting at main gate")
    soon = observe("F6", "2026-01-10T14:02:00", "Person waiting at main gate")
    later = observe("F7", "2026-01-10T14:06:00", "Person waiting at main gate")
    assert "ZONE_DWELL_TIME" not in rules(first, soon)
    assert "ZONE_DWELL_TIME" in rules(first, soon, later)


def test_truck_query_finds_f150():
    rows = [asdict(observe("T1", "2026-01-10T12:00:00", "Blue Ford F150 at garage", zone="Garage"))]
    assert "frame T1" in _local_answer("show all truck events", rows, [])


def test_plural_workers_are_people():
    assert observe("W1", "2026-01-10T09:00:00", "Two workers walking").object_type == "person"


def test_sightings_days_apart_are_not_loitering():
    a = observe("D1", "2026-01-10T09:00:00", "Person walking")
    b = observe("D2", "2026-01-14T09:00:00", "Person walking")
    assert "ZONE_DWELL_TIME" not in rules(a, b)


def test_growing_loiter_keeps_one_alert_id():
    seen = [observe(f"L{m}", f"2026-01-10T14:0{m}:00", "Person waiting") for m in (0, 6, 8)]
    ids = lambda items: [a.alert_id for a in evaluate_alerts(items) if a.rule_id == "ZONE_DWELL_TIME"]
    assert ids(seen[:2]) == ids(seen) == ["ALT-LOITER-L0"]


def test_vehicle_at_night():
    assert "NIGHT_VEHICLE" in rules(observe("V1", "2026-01-10T02:15:00", "Delivery van entering"))


def test_bad_timestamp_rejected():
    with pytest.raises(ValueError):
        observe("X1", "yesterday", "Person walking")