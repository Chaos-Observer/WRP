"""Reproducible, assumption-based WRP region capacity planning simulation.

This is not a Rust benchmark and its output is not a product capacity promise.
Python 3.10+, standard library only.
"""
from __future__ import annotations

import argparse
import json
import random
from dataclasses import asdict, dataclass
from statistics import mean
from pathlib import Path

MODEL = "wrp-region-capacity-planning/1"
DISCLAIMER = (
    "Planning estimate only. Rates and limits are explicit assumptions, not measured Rust node capacity, "
    "not a service-level objective, and not a release capacity claim."
)


@dataclass(frozen=True)
class Scenario:
    name: str
    seed: int
    active_individuals: int
    regions: int
    hotspot_fraction: float
    hot_region_share: float
    writes_per_person_per_second: float
    migration_probability_per_person_per_minute: float
    boundary_burst_probability_per_region_per_minute: float
    peer_interaction_probability: float
    node_write_budget_per_second: float
    replica_failure_reserve_fraction: float = 0.30

    def validate(self) -> None:
        if not self.name or self.seed < 0 or self.active_individuals < 0 or self.regions < 1:
            raise ValueError("name, nonnegative seed and population, and at least one region are required")
        if not 0 <= self.hotspot_fraction <= 1 or not 0 <= self.hot_region_share <= 1:
            raise ValueError("hotspot shares must be in [0, 1]")
        if not 0 <= self.migration_probability_per_person_per_minute <= 1:
            raise ValueError("migration probability must be in [0, 1]")
        if not 0 <= self.boundary_burst_probability_per_region_per_minute <= 1:
            raise ValueError("boundary burst probability must be in [0, 1]")
        if not 0 <= self.peer_interaction_probability <= 1:
            raise ValueError("peer interaction probability must be in [0, 1]")
        if self.writes_per_person_per_second < 0 or self.node_write_budget_per_second <= 0:
            raise ValueError("write rates must be nonnegative and node budget positive")
        if not 0 <= self.replica_failure_reserve_fraction < 1:
            raise ValueError("failure reserve must be in [0, 1)")


def _weighted_region(rng: random.Random, regions: int, hot_fraction: float, hot_share: float) -> int:
    if regions == 1 or rng.random() >= hot_fraction:
        return rng.randrange(regions)
    hot_regions = max(1, (regions + 9) // 10)
    return rng.randrange(hot_regions) if rng.random() < hot_share else rng.randrange(regions)


def _weighted_pick(rng: random.Random, weights: list[int]) -> int:
    total = sum(weights)
    if total <= 0:
        return rng.randrange(len(weights))
    choice = rng.randrange(total)
    for index, weight in enumerate(weights):
        choice -= weight
        if choice < 0:
            return index
    return len(weights) - 1


def simulate(scenario: Scenario) -> dict:
    """Simulate one synthetic 60-second minute with deterministic PRNG inputs."""
    scenario.validate()
    rng = random.Random(scenario.seed)
    regions = [0] * scenario.regions
    for _ in range(scenario.active_individuals):
        regions[_weighted_region(rng, scenario.regions, scenario.hotspot_fraction, scenario.hot_region_share)] += 1

    initial = list(regions)
    migrations = 0
    boundary_bursts = 0
    cross_region_interactions = 0
    sampled_interactions = 0
    for _ in range(scenario.active_individuals):
        if rng.random() < scenario.migration_probability_per_person_per_minute and scenario.regions > 1:
            source = _weighted_pick(rng, regions)
            destination = rng.randrange(scenario.regions - 1)
            if destination >= source:
                destination += 1
            regions[source] -= 1
            regions[destination] += 1
            migrations += 1
        if rng.random() < scenario.peer_interaction_probability:
            a = _weighted_pick(rng, regions)
            b = _weighted_pick(rng, regions)
            sampled_interactions += 1
            cross_region_interactions += int(a != b)

    for _ in range(scenario.regions):
        if rng.random() < scenario.boundary_burst_probability_per_region_per_minute:
            boundary_bursts += 1

    # Assumed base writes plus migration and burst overhead. Burst overhead is
    # intentionally explicit because real boundary merge cost requires a benchmark.
    assumed_migration_writes = 2.0
    assumed_boundary_writes = 100.0
    base_writes = scenario.active_individuals * scenario.writes_per_person_per_second
    migration_writes = migrations * assumed_migration_writes / 60.0
    boundary_writes = boundary_bursts * assumed_boundary_writes / 60.0
    zone_writes = [count * scenario.writes_per_person_per_second for count in regions]
    if scenario.regions:
        zone_writes[regions.index(max(regions))] += migration_writes + boundary_writes
    usable_budget = scenario.node_write_budget_per_second * (1 - scenario.replica_failure_reserve_fraction)
    peak_zone_writes = max(zone_writes, default=0.0)
    utilization = peak_zone_writes / usable_budget
    warning_threshold = 0.80
    total_writes = base_writes + migration_writes + boundary_writes
    cross_rate = cross_region_interactions / sampled_interactions if sampled_interactions else 0.0
    return {
        "scenario": scenario.name,
        "seed": scenario.seed,
        "assumption": asdict(scenario),
        "active_individuals": scenario.active_individuals,
        "regions": scenario.regions,
        "initial_population_by_region": initial,
        "population_by_region_after_minute": regions,
        "migration_events_per_minute": migrations,
        "boundary_burst_regions_per_minute": boundary_bursts,
        "state_writes_per_second_estimate": round(total_writes, 3),
        "peak_region_writes_per_second_estimate": round(peak_zone_writes, 3),
        "usable_node_budget_after_failure_reserve_per_second": round(usable_budget, 3),
        "peak_region_utilization": round(utilization, 4),
        "sampled_peer_interactions": sampled_interactions,
        "cross_region_interactions": cross_region_interactions,
        "cross_region_communication_rate": round(cross_rate, 4),
        "warning_threshold": warning_threshold,
        "warning": utilization >= warning_threshold,
        "over_capacity_under_assumptions": peak_zone_writes > usable_budget,
        "interpretation": "Use as a load-test scenario. Replace every assumed rate and overhead with measured values before capacity decisions.",
    }


def standard_scenarios() -> list[Scenario]:
    """30 reproducible combinations spanning load, hotspots and mobility."""
    scenarios = []
    populations = (1_000, 5_000, 20_000)
    region_counts = (4, 16)
    hotspot_levels = ((0.0, 0.0), (0.5, 0.7), (0.9, 0.9))
    mobility = (0.001, 0.02)
    for index in range(30):
        population = populations[index % len(populations)]
        region_count = region_counts[(index // 3) % len(region_counts)]
        hot_fraction, hot_share = hotspot_levels[(index // 6) % len(hotspot_levels)]
        migration = mobility[(index // 15) % len(mobility)]
        scenarios.append(Scenario(
            name=f"seed-{index:02d}-n{population}-r{region_count}-hot{int(hot_fraction*100)}-move{migration}",
            seed=20261221 + index,
            active_individuals=population,
            regions=region_count,
            hotspot_fraction=hot_fraction,
            hot_region_share=hot_share,
            writes_per_person_per_second=0.08 + (index % 4) * 0.04,
            migration_probability_per_person_per_minute=migration,
            boundary_burst_probability_per_region_per_minute=0.05 + (index % 5) * 0.10,
            peer_interaction_probability=0.15 + (index % 3) * 0.20,
            node_write_budget_per_second=2_000 + (index % 4) * 500,
        ))
    return scenarios


def run_suite(scenarios: list[Scenario]) -> dict:
    if not scenarios:
        raise ValueError("at least one scenario is required")
    results = [simulate(s) for s in scenarios]
    return {
        "model": MODEL,
        "disclaimer": DISCLAIMER,
        "scenario_count": len(results),
        "warning_count": sum(result["warning"] for result in results),
        "over_capacity_count_under_assumptions": sum(result["over_capacity_under_assumptions"] for result in results),
        "mean_cross_region_communication_rate": round(mean(r["cross_region_communication_rate"] for r in results), 4),
        "maximum_peak_region_utilization": max(r["peak_region_utilization"] for r in results),
        "results": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--output", type=Path, help="write JSON report to this path")
    args = parser.parse_args()
    report = run_suite(standard_scenarios())
    encoded = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    if args.json or not args.output:
        print(encoded, end="")
    else:
        print(f"{report['scenario_count']} scenarios; {report['warning_count']} warnings; "
              f"{report['over_capacity_count_under_assumptions']} over assumed budgets; "
              f"mean cross-region rate {report['mean_cross_region_communication_rate']}")


if __name__ == "__main__":
    main()
