import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine import parse_frame_dict, parse_observation, evaluate_alerts
from demo_data import DEMO_FRAMES

class SentinelXTests(unittest.TestCase):
    def setUp(self):
        self.observations = [parse_observation(parse_frame_dict(x)) for x in DEMO_FRAMES]

    def test_truck_is_structured(self):
        truck = next(x for x in self.observations if x.frame_id == "F001")
        self.assertEqual(truck.object_type, "vehicle")
        self.assertEqual(truck.object_label, "Ford F150 truck")

    def test_midnight_person_alert(self):
        alerts = evaluate_alerts(self.observations)
        self.assertTrue(any(a.rule_id == "NIGHT_ACTIVITY" and "F011" in a.evidence_frames for a in alerts))

    def test_restricted_zone_alert(self):
        alerts = evaluate_alerts(self.observations)
        self.assertTrue(any(a.rule_id == "RESTRICTED_ZONE_PERSON" and "F006" in a.evidence_frames for a in alerts))

    def test_dwell_alert_has_multiple_evidence_frames(self):
        alerts = evaluate_alerts(self.observations)
        dwell = [a for a in alerts if a.rule_id == "ZONE_DWELL_TIME"]
        self.assertTrue(dwell)
        self.assertGreaterEqual(len(dwell[0].evidence_frames), 2)

    def test_f150_enters_twice(self):
        entries = [x for x in self.observations if x.object_label == "Ford F150 truck" and x.activity == "entry"]
        self.assertEqual([x.frame_id for x in entries], ["F002", "F015"])

    def test_night_vehicle_alert(self):
        alerts = evaluate_alerts(self.observations)
        self.assertTrue(any(a.rule_id == "NIGHT_VEHICLE" and "F014" in a.evidence_frames for a in alerts))

    def test_altitude_alert(self):
        alerts = evaluate_alerts(self.observations)
        self.assertTrue(any(a.rule_id == "ALTITUDE_LIMIT" and "F014" in a.evidence_frames for a in alerts))

if __name__ == "__main__": unittest.main()