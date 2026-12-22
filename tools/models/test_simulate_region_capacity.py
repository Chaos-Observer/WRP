"""Unit tests for the reproducible region-capacity planning model."""
import unittest

from simulate_region_capacity import Scenario, run_suite, simulate, standard_scenarios


class CapacitySimulationTests(unittest.TestCase):
    def test_standard_suite_has_thirty_fixed_seed_scenarios(self):
        scenarios = standard_scenarios()
        self.assertEqual(len(scenarios), 30)
        self.assertEqual(len({scenario.seed for scenario in scenarios}), 30)
        self.assertTrue(all(scenario.regions in (4, 16) for scenario in scenarios))

    def test_simulation_is_deterministic(self):
        scenario = standard_scenarios()[19]
        self.assertEqual(simulate(scenario), simulate(scenario))

    def test_population_conserved_under_migration(self):
        result = simulate(Scenario("conservation", 9, 1000, 8, .5, .7, .1, .5, .5, .8, 1000))
        self.assertEqual(sum(result["population_by_region_after_minute"]), 1000)
        self.assertGreater(result["migration_events_per_minute"], 0)

    def test_single_region_has_no_cross_region_communication(self):
        result = simulate(Scenario("one-region", 1, 100, 1, .9, .9, .1, .5, .4, 1.0, 1000))
        self.assertEqual(result["cross_region_communication_rate"], 0.0)
        self.assertEqual(result["regions"], 1)

    def test_node_failure_reserve_reduces_usable_budget(self):
        result = simulate(Scenario("reserve", 3, 0, 2, 0, 0, 0, 0, 0, 0, 1000, .3))
        self.assertEqual(result["usable_node_budget_after_failure_reserve_per_second"], 700.0)

    def test_invalid_parameters_fail_closed(self):
        with self.assertRaises(ValueError):
            simulate(Scenario("invalid", 1, -1, 2, 0, 0, .1, 0, 0, 0, 1000))
        with self.assertRaises(ValueError):
            simulate(Scenario("invalid", 1, 1, 2, 0, 0, .1, 0, 0, 0, 1000, 1.0))

    def test_suite_reports_aggregates_without_claiming_measured_capacity(self):
        report = run_suite(standard_scenarios())
        self.assertEqual(report["scenario_count"], 30)
        self.assertIn("not measured Rust node capacity", report["disclaimer"])
        self.assertGreaterEqual(report["warning_count"], 0)
        self.assertTrue(all("warning_threshold" in row for row in report["results"]))


if __name__ == "__main__":
    unittest.main()
