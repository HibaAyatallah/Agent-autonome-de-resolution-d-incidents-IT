from incident_response.remediation.models import (
    ApprovalStatus,
    NetworkLatencyParameters,
    NetworkReachabilityParameters,
    ProposedActionType,
    ProposedRemediationPlan,
    ResourceReviewParameters,
)
from incident_response.verification.models import (
    ManualVerificationRequest,
    NetworkLatencyObservation,
    NetworkObservation,
    ResourceObservation,
    VerificationResult,
    VerificationStatus,
)


class IncidentVerifier:
    """Compare a human-submitted follow-up observation with an approved proposal."""

    def verify(
        self,
        plan: ProposedRemediationPlan,
        request: ManualVerificationRequest,
        *,
        reviewer_id: str,
    ) -> VerificationResult:
        if plan.approval_status != ApprovalStatus.APPROVED:
            raise ValueError("The remediation plan must be approved before verification.")
        action = next((item for item in plan.actions if item.action_id == request.action_id), None)
        if action is None:
            raise ValueError("The action_id does not belong to this incident's plan.")

        observation = request.observation
        baseline: dict[str, str | int | float | bool | None]
        limitations = [
            "L'intervention est déclarée par le réviseur ; le système ne l'a ni exécutée ni observée.",
            "Le résultat compare un instantané de suivi à un critère du plan ; il ne prouve pas la causalité.",
            "Cette vérification ne marque jamais l'incident comme résolu.",
        ]

        if action.action_type == ProposedActionType.REVIEW_RESOURCE_METRICS:
            if not isinstance(action.parameters, ResourceReviewParameters):
                raise ValueError("The approved resource action has invalid parameters.")
            if not isinstance(observation, ResourceObservation):
                raise ValueError("A resource action requires a resource_metric observation.")
            if observation.metric != action.parameters.metric:
                raise ValueError("The follow-up metric does not match the approved action.")
            expected = (
                f"{observation.metric.value} <= {action.parameters.threshold_percent:g}%"
            )
            actual = f"{observation.metric.value} = {observation.value_percent:g}%"
            status = (
                VerificationStatus.CONDITION_MET
                if observation.value_percent <= action.parameters.threshold_percent
                else VerificationStatus.CONDITION_NOT_MET
            )
            baseline = {
                "metric": action.parameters.metric.value,
                "observed_percent": action.parameters.observed_percent,
                "threshold_percent": action.parameters.threshold_percent,
            }
        elif action.action_type == ProposedActionType.VERIFY_NETWORK_REACHABILITY:
            if not isinstance(action.parameters, NetworkReachabilityParameters):
                raise ValueError("The approved network action has invalid parameters.")
            if not isinstance(observation, NetworkObservation):
                raise ValueError("A network action requires a network_reachability observation.")
            if observation.target_name != action.parameters.target_name:
                raise ValueError("The follow-up target does not match the approved action.")
            expected = f"{observation.target_name} reachable"
            actual = f"{observation.target_name} reachable={str(observation.reachable).lower()}"
            status = (
                VerificationStatus.CONDITION_MET
                if observation.reachable
                else VerificationStatus.CONDITION_NOT_MET
            )
            baseline = {
                "target_name": action.parameters.target_name,
                "reachable": action.parameters.reachable,
            }
        elif action.action_type == ProposedActionType.REVIEW_NETWORK_LATENCY:
            if not isinstance(action.parameters, NetworkLatencyParameters):
                raise ValueError("The approved latency action has invalid parameters.")
            if not isinstance(observation, NetworkLatencyObservation):
                raise ValueError("A latency action requires a network_latency observation.")
            if observation.target_name != action.parameters.target_name:
                raise ValueError("The follow-up target does not match the approved action.")
            expected = "Une série temporelle et un seuil de latence établis"
            actual = f"latence ponctuelle={observation.latency_ms:g} ms"
            status = VerificationStatus.INCONCLUSIVE
            baseline = {
                "target_name": action.parameters.target_name,
                "latency_ms": action.parameters.latency_ms,
            }
            limitations.append(
                "Une mesure isolée sans seuil de référence ni série temporelle est insuffisante."
            )
        else:
            raise ValueError("This action type is not supported by the verifier.")

        return VerificationResult(
            incident_id=plan.incident_id,
            plan_id=plan.plan_id,
            action_id=action.action_id,
            status=status,
            reviewer_id=reviewer_id,
            reported_intervention=request.reported_intervention,
            expected_condition=expected,
            observed_condition=actual,
            baseline=baseline,
            follow_up=observation,
            limitations=limitations,
        )
