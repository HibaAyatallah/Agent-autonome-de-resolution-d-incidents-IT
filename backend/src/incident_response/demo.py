"""Create clearly labeled synthetic incident records for local dashboard demos."""

from __future__ import annotations

import argparse
import json
from uuid import NAMESPACE_URL, uuid5

from incident_response.memory.repository import IncidentMemoryRepository
from incident_response.monitoring.models import NetworkProbeResult, SystemMetrics
from incident_response.monitoring.simulation import simulate_snapshot
from incident_response.orchestration.models import IncidentInput, IncidentOrigin
from incident_response.orchestration.workflow import IncidentWorkflow

_SCENARIOS = (
    {
        "name": "CPU saturation",
        "description": "Application latency increased during a synthetic CPU saturation scenario.",
        "cpu": 98.0,
        "ram": 54.0,
        "disk": 42.0,
    },
    {
        "name": "Memory pressure",
        "description": "Synthetic memory pressure accompanies slow application responses.",
        "cpu": 48.0,
        "ram": 97.0,
        "disk": 57.0,
    },
    {
        "name": "Disk capacity warning",
        "description": "A synthetic disk utilization alert reports low remaining capacity.",
        "cpu": 24.0,
        "ram": 63.0,
        "disk": 97.0,
    },
    {
        "name": "Network reachability",
        "description": "Synthetic network connectivity checks report an unreachable service.",
        "cpu": 22.0,
        "ram": 41.0,
        "disk": 36.0,
        "reachable": False,
    },
    {
        "name": "Network latency",
        "description": "Synthetic network probe reports elevated response latency.",
        "cpu": 31.0,
        "ram": 52.0,
        "disk": 44.0,
        "reachable": True,
        "latency": 825.0,
    },
    {
        "name": "SSH alert review",
        "description": "Synthetic SSH authentication failure alert requires security review.",
        "cpu": 19.0,
        "ram": 38.0,
        "disk": 33.0,
        "alerts": [
            {
                "source_type": "log",
                "alert_name": "SSH Authentication Failure",
                "summary": "Synthetic alert fixture; no raw authentication logs are included.",
            }
        ],
    },
    {
        "name": "Routine baseline",
        "description": "Synthetic baseline snapshot with no threshold alert.",
        "cpu": 18.0,
        "ram": 32.0,
        "disk": 39.0,
    },
    {
        "name": "Insufficient telemetry",
        "description": "Synthetic service degradation report without measurements or log evidence.",
        "cpu": None,
        "ram": None,
        "disk": None,
    },
    {
        "name": "CPU warning",
        "description": "Synthetic CPU usage warning reported during a short traffic spike.",
        "cpu": 86.0,
        "ram": 48.0,
        "disk": 40.0,
    },
    {
        "name": "RAM warning",
        "description": "Synthetic RAM usage warning reported for a test service.",
        "cpu": 38.0,
        "ram": 89.0,
        "disk": 48.0,
    },
    {
        "name": "Disk warning",
        "description": "Synthetic disk usage warning reported for a test volume.",
        "cpu": 22.0,
        "ram": 45.0,
        "disk": 88.0,
    },
    {
        "name": "Network healthy",
        "description": "Synthetic network reachability check succeeds for the configured test target.",
        "cpu": 35.0,
        "ram": 45.0,
        "disk": 48.0,
        "reachable": True,
        "latency": 28.0,
    },
)


def build_demo_inputs(count: int = 24) -> list[IncidentInput]:
    """Build deterministic, synthetic inputs; repeated runs update the same records."""
    if not 1 <= count <= 100:
        raise ValueError("count must be between 1 and 100.")

    inputs = []
    for index in range(count):
        scenario = _SCENARIOS[index % len(_SCENARIOS)]
        metrics = None
        if scenario["cpu"] is not None:
            metrics = SystemMetrics(
                hostname=f"demo-host-{index % 6 + 1}",
                cpu_percent=scenario["cpu"],
                ram_percent=scenario["ram"],
                ram_available_bytes=int((100 - scenario["ram"]) * 1024 * 1024),
                disk_percent=scenario["disk"],
                disk_free_bytes=int((100 - scenario["disk"]) * 1024 * 1024),
            )
        network_checks = []
        if "reachable" in scenario:
            network_checks.append(
                NetworkProbeResult(
                    name="demo-service",
                    host="demo.internal",
                    port=443,
                    dns_resolved=scenario["reachable"],
                    reachable=scenario["reachable"],
                    latency_ms=scenario.get("latency"),
                    error=None if scenario["reachable"] else "synthetic_unreachable",
                )
            )
        snapshot = (
            simulate_snapshot(metrics, network_checks=network_checks)
            if metrics is not None
            else None
        )
        inputs.append(
            IncidentInput(
                incident_id=uuid5(NAMESPACE_URL, f"aiops-dashboard-demo-{index + 1}"),
                origin=IncidentOrigin.SIMULATION,
                description=(
                    f"[DEMO · SYNTHÉTIQUE] {scenario['name']} — {scenario['description']} "
                    f"Exemple {index + 1:02d}."
                ),
                alert_records=scenario.get("alerts", []),
                monitoring_snapshot=snapshot,
            )
        )
    return inputs


def seed_demo_data(count: int = 24) -> list[dict[str, object]]:
    """Run the real diagnostic workflow and persist its generated demo cases."""
    results = []
    with IncidentMemoryRepository() as repository:
        workflow = IncidentWorkflow(memory_repository=repository)
        for incident in build_demo_inputs(count):
            assessment = workflow.run(incident)
            results.append(
                {
                    "incident_id": str(assessment.incident_id),
                    "description": assessment.description,
                    "priority": assessment.priority.value,
                    "categories": assessment.categories,
                    "status": assessment.status.value,
                    "origin": assessment.origin.value,
                }
            )
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=24, help="Number of synthetic incidents (1–100).")
    args = parser.parse_args()
    print(json.dumps(seed_demo_data(args.count), ensure_ascii=False, indent=2))
    print(
        "\nDemo fixtures use simulated inputs, are labeled [DEMO · SYNTHÉTIQUE], "
        "and do not execute remediation."
    )


if __name__ == "__main__":
    main()
