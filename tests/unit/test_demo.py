import unittest

from incident_response.demo import build_demo_inputs
from incident_response.orchestration.models import IncidentOrigin


class DemoDataTests(unittest.TestCase):
    def test_default_demo_is_varied_labeled_synthetic_and_idempotent(self) -> None:
        first = build_demo_inputs()
        second = build_demo_inputs()

        self.assertEqual(len(first), 24)
        self.assertEqual({item.origin for item in first}, {IncidentOrigin.SIMULATION})
        self.assertTrue(all(item.description.startswith("[DEMO · SYNTHÉTIQUE]") for item in first))
        self.assertEqual(len({item.incident_id for item in first}), len(first))
        self.assertEqual(
            [item.incident_id for item in first],
            [item.incident_id for item in second],
        )
        self.assertGreaterEqual(len({item.description.split(" — ")[0] for item in first}), 12)
        self.assertTrue(any(item.monitoring_snapshot is None for item in first))
        self.assertTrue(any(item.monitoring_snapshot for item in first))

    def test_demo_count_is_bounded(self) -> None:
        for count in (0, 101):
            with self.subTest(count=count), self.assertRaises(ValueError):
                build_demo_inputs(count)


if __name__ == "__main__":
    unittest.main()
