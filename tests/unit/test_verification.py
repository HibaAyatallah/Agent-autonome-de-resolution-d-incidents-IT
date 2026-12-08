import unittest
from uuid import uuid4

from incident_response.agents.models import FindingSeverity
from incident_response.reasoning.models import (
    CauseHypothesis,
    ConfidenceLevel,
    ReasoningAssessment,
    ReasoningEvidence,
    ReasoningStatus,
)
from incident_response.remediation.models import ApprovalStatus, ProposedRemediationPlan
from incident_response.remediation.planner import RemediationPlanner
from incident_response.verification.models import (
    ManualVerificationRequest,
    NetworkLatencyObservation,
    VerificationStatus,
)
from incident_response.verification.service import IncidentVerifier


class IncidentVerifierTests(unittest.TestCase):
    def approved_resource_plan(self) -> ProposedRemediationPlan:
        evidence = [
            ReasoningEvidence(
                agent_id="system",
                finding_code="resource_cpu_high",
                finding_title="CPU élevée",
                severity=FindingSeverity.CRITICAL,
                source="host_metrics",
                field="cpu_percent",
                value=97,
                unit="percent",
            ),
            ReasoningEvidence(
                agent_id="system",
                finding_code="resource_cpu_high",
                finding_title="CPU élevée",
                severity=FindingSeverity.CRITICAL,
                source="monitoring_rule",
                field="threshold_percent",
                value=95,
                unit="percent",
            ),
        ]
        hypothesis = CauseHypothesis(
            hypothesis_id="system_resource_pressure",
            title="Pression sur les ressources",
            explanation="CPU élevée observée.",
            confidence=ConfidenceLevel.LOW,
            confidence_rationale="Une observation ne confirme pas la cause.",
            supporting_evidence=evidence,
        )
        plan = RemediationPlanner().build(
            uuid4(),
            ReasoningAssessment(
                status=ReasoningStatus.ANALYZED,
                summary="Signal CPU.",
                hypotheses=[hypothesis],
            ),
        )
        data = plan.model_dump(mode="json")
        data.update(
            approval_status=ApprovalStatus.APPROVED.value,
            approval_decided_at="2026-12-08T10:00:00+00:00",
            approval_decided_by="reviewer-test",
        )
        return ProposedRemediationPlan.model_validate(data)

    def approved_latency_plan(self) -> ProposedRemediationPlan:
        evidence = [
            ReasoningEvidence(
                agent_id="network",
                finding_code="network_latency_high",
                finding_title="Latence réseau élevée",
                severity=FindingSeverity.WARNING,
                source="tcp_probe",
                field="target_name",
                value="internal-api",
            ),
            ReasoningEvidence(
                agent_id="network",
                finding_code="network_latency_high",
                finding_title="Latence réseau élevée",
                severity=FindingSeverity.WARNING,
                source="tcp_probe",
                field="latency_ms",
                value=240,
                unit="ms",
            ),
        ]
        hypothesis = CauseHypothesis(
            hypothesis_id="network_latency",
            title="Latence réseau",
            explanation="Une sonde indique une latence élevée.",
            confidence=ConfidenceLevel.LOW,
            confidence_rationale="Une mesure ponctuelle ne confirme pas la cause.",
            supporting_evidence=evidence,
        )
        plan = RemediationPlanner().build(
            uuid4(),
            ReasoningAssessment(
                status=ReasoningStatus.ANALYZED,
                summary="Signal de latence.",
                hypotheses=[hypothesis],
            ),
        )
        data = plan.model_dump(mode="json")
        data.update(
            approval_status=ApprovalStatus.APPROVED.value,
            approval_decided_at="2026-12-08T10:00:00+00:00",
            approval_decided_by="reviewer-test",
        )
        return ProposedRemediationPlan.model_validate(data)

    def test_resource_condition_met_is_recorded_without_claiming_resolution(self) -> None:
        plan = self.approved_resource_plan()
        result = IncidentVerifier().verify(
            plan,
            ManualVerificationRequest(
                action_id=plan.actions[0].action_id,
                reported_intervention="Redémarrage effectué manuellement par l'opérateur.",
                observation={
                    "observation_type": "resource_metric",
                    "metric": "cpu",
                    "value_percent": 42,
                },
            ),
            reviewer_id="reviewer-test",
        )
        self.assertEqual(result.status, VerificationStatus.CONDITION_MET)
        self.assertFalse(result.incident_resolved)
        self.assertIn("causalité", result.limitations[1])

    def test_resource_condition_not_met_does_not_claim_success(self) -> None:
        plan = self.approved_resource_plan()
        result = IncidentVerifier().verify(
            plan,
            ManualVerificationRequest(
                action_id=plan.actions[0].action_id,
                reported_intervention="Intervention manuelle déclarée.",
                observation={
                    "observation_type": "resource_metric",
                    "metric": "cpu",
                    "value_percent": 96,
                },
            ),
            reviewer_id="reviewer-test",
        )
        self.assertEqual(result.status, VerificationStatus.CONDITION_NOT_MET)
        self.assertFalse(result.incident_resolved)

    def test_single_latency_measurement_is_inconclusive(self) -> None:
        plan = self.approved_latency_plan()
        result = IncidentVerifier().verify(
            plan,
            ManualVerificationRequest(
                action_id=plan.actions[0].action_id,
                reported_intervention="Test",
                observation=NetworkLatencyObservation(
                    target_name="internal-api", latency_ms=23
                ),
            ),
            reviewer_id="reviewer-test",
        )
        self.assertEqual(result.status, VerificationStatus.INCONCLUSIVE)
        self.assertFalse(result.incident_resolved)

    def test_unapproved_plan_and_mismatched_metric_are_rejected(self) -> None:
        plan = self.approved_resource_plan()
        pending = plan.model_copy(update={"approval_status": ApprovalStatus.PENDING_APPROVAL})
        request = ManualVerificationRequest(
            action_id=plan.actions[0].action_id,
            reported_intervention="Intervention déclarée.",
            observation={
                "observation_type": "resource_metric",
                "metric": "ram",
                "value_percent": 30,
            },
        )
        with self.assertRaisesRegex(ValueError, "approved"):
            IncidentVerifier().verify(pending, request, reviewer_id="reviewer-test")
        with self.assertRaisesRegex(ValueError, "does not match"):
            IncidentVerifier().verify(plan, request, reviewer_id="reviewer-test")

    def test_latency_observation_is_inconclusive_without_a_threshold_or_time_series(self) -> None:
        plan = self.approved_latency_plan()
        request = ManualVerificationRequest(
            action_id=plan.actions[0].action_id,
            reported_intervention="L'opérateur indique avoir modifié le chemin réseau.",
            observation={
                "observation_type": "network_latency",
                "target_name": "internal-api",
                "latency_ms": 23,
            },
        )
        result = IncidentVerifier().verify(plan, request, reviewer_id="reviewer-test")
        self.assertEqual(result.status, VerificationStatus.INCONCLUSIVE)
        self.assertFalse(result.incident_resolved)
        self.assertTrue(any("série temporelle" in item for item in result.limitations))


if __name__ == "__main__":
    unittest.main()
