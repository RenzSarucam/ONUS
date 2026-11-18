import unittest
from analysis.aggregator import aggregate


class AggregationEvidenceTests(unittest.TestCase):
    def test_preserves_long_evidence_and_target_boundaries_without_mutating_input(self):
        prefix = "x" * 120
        original = {"module": "headers", "target": "a.example", "type": "fixture",
                    "evidence": prefix + "a", "found_by": ["headers"]}
        rows = [original, {**original, "evidence": prefix + "b"},
                {**original, "target": "b.example"}, {**original, "found_by": ["offline_capture"]}]
        result = aggregate([{"module": "headers", "findings": rows}])
        self.assertEqual(result["total"], 3)
        self.assertEqual(original["found_by"], ["headers"])
        self.assertEqual(result["findings"][0]["found_by"], ["headers", "offline_capture"])

    def test_response_groups_stay_with_the_recorded_target(self):
        rows = [{"target": host, "type": "fixture", "evidence": str(index),
                 "http_status": 200, "http_size": 120}
                for host in ("a.example", "b.example") for index in range(4)]
        self.assertEqual(aggregate([{"findings": rows}])["total"], 8)
