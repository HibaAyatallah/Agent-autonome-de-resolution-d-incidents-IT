import hmac
from datetime import UTC, datetime
from threading import Lock
from uuid import UUID

from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import ValidationError
from pydantic_settings.exceptions import SettingsError

from incident_response.memory.repository import IncidentMemoryRepository, sanitize_memory_text
from incident_response.memory.schemas import IncidentHistoryResponse
from incident_response.orchestration.models import IncidentAssessment, IncidentInput
from incident_response.orchestration.workflow import IncidentWorkflow
from incident_response.remediation.models import (
    ApprovalStatus,
    ProposedRemediationPlan,
    RemediationDecision,
)
from incident_response.remediation.settings import RemediationApprovalSettings
from incident_response.verification.models import ManualVerificationRequest, VerificationResult
from incident_response.verification.service import IncidentVerifier

router = APIRouter()
workflow: IncidentWorkflow | None = None
workflow_lock = Lock()


def get_workflow() -> IncidentWorkflow:
    global workflow
    if workflow is None:
        with workflow_lock:
            if workflow is None:
                workflow = IncidentWorkflow(memory_repository=IncidentMemoryRepository())
    return workflow


@router.get("/analytics", tags=["incidents"])
def incident_analytics() -> dict[str, object]:
    """Aggregate persisted diagnostic records without inferring unrecorded outcomes."""
    repository = get_workflow().memory_repository
    if repository is None:
        return {
            "total": 0,
            "sample_size": 0,
            "items": [],
            "categories": {},
            "priorities": {},
            "pending_approvals": 0,
            "verified_resolved": 0,
            "limitations": [],
        }
    page = repository.list_history(limit=100, offset=0)
    items = page.items
    categories: dict[str, int] = {}
    priorities: dict[str, int] = {}
    for item in items:
        for category in item.categories:
            categories[category] = categories.get(category, 0) + 1
        priorities[item.priority] = priorities.get(item.priority, 0) + 1
    return {
        "total": page.total,
        "sample_size": len(items),
        "items": [item.model_dump(mode="json") for item in items],
        "categories": categories,
        "priorities": priorities,
        "pending_approvals": sum(
            1
            for item in items
            if item.proposed_remediation
            and item.proposed_remediation.approval_status == ApprovalStatus.PENDING_APPROVAL
        ),
        "verified_resolved": sum(1 for item in items if item.final_status == "resolved_verified"),
        "limitations": [
            "Aggregates use the most recent 100 records; category and priority counts describe that sample.",
            "Diagnostic and acknowledgment durations are not persisted.",
            "Only an explicit verified final_status is counted as resolved.",
        ],
    }


@router.post("/diagnose", response_model=IncidentAssessment, tags=["incidents"])
def diagnose_incident(incident: IncidentInput) -> IncidentAssessment:
    return get_workflow().run(incident)


def _authenticate_reviewer(approval_token: str | None) -> str:
    try:
        settings = RemediationApprovalSettings()
    except (SettingsError, ValidationError) as exc:
        raise HTTPException(
            status_code=503,
            detail="Reviewer credentials are invalid or unavailable.",
        ) from exc

    reviewers = getattr(settings, "reviewers", [])
    authenticated_reviewer: str | None = None
    if reviewers:
        if approval_token is not None:
            for reviewer in reviewers:
                if hmac.compare_digest(approval_token, reviewer.token.get_secret_value()):
                    authenticated_reviewer = reviewer.reviewer_id
    else:
        expected_token = settings.token.get_secret_value()
        if len(expected_token) < 32 or not settings.reviewer_id:
            raise HTTPException(
                status_code=503,
                detail="Reviewer credentials are not configured.",
            )
        if approval_token is not None and hmac.compare_digest(approval_token, expected_token):
            authenticated_reviewer = settings.reviewer_id

    if authenticated_reviewer is None:
        raise HTTPException(status_code=401, detail="Invalid reviewer credentials.")
    return authenticated_reviewer


@router.get(
    "/{incident_id}/remediation-plan",
    response_model=ProposedRemediationPlan,
    tags=["incidents"],
)
def get_incident_remediation_plan(incident_id: UUID) -> ProposedRemediationPlan:
    repository = get_workflow().memory_repository
    if repository is None:
        raise HTTPException(status_code=503, detail="Incident memory is not configured.")
    plan = repository.get_remediation_plan(str(incident_id))
    if plan is None:
        raise HTTPException(
            status_code=404, detail="No remediation plan is stored for this incident."
        )
    return plan


@router.post(
    "/{incident_id}/remediation-plan/decision",
    response_model=ProposedRemediationPlan,
    tags=["incidents"],
)
def decide_incident_remediation_plan(
    incident_id: UUID,
    request: RemediationDecision,
    approval_token: str | None = Header(default=None, alias="X-Approval-Token"),
) -> ProposedRemediationPlan:
    authenticated_reviewer = _authenticate_reviewer(approval_token)

    repository = get_workflow().memory_repository
    if repository is None:
        raise HTTPException(status_code=503, detail="Incident memory is not configured.")
    decision = ApprovalStatus.APPROVED if request.decision == "approve" else ApprovalStatus.REJECTED
    try:
        plan = repository.record_remediation_decision(
            str(incident_id),
            decision=decision,
            reviewer_id=authenticated_reviewer,
            note=request.note,
            decided_at=datetime.now(UTC),
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if plan is None:
        raise HTTPException(
            status_code=404, detail="No remediation plan is stored for this incident."
        )
    return plan


@router.post(
    "/{incident_id}/verification",
    response_model=VerificationResult,
    tags=["incidents"],
)
def verify_manual_intervention(
    incident_id: UUID,
    request: ManualVerificationRequest,
    approval_token: str | None = Header(default=None, alias="X-Approval-Token"),
) -> VerificationResult:
    reviewer_id = _authenticate_reviewer(approval_token)
    repository = get_workflow().memory_repository
    if repository is None:
        raise HTTPException(status_code=503, detail="Incident memory is not configured.")
    plan = repository.get_remediation_plan(str(incident_id))
    if plan is None:
        raise HTTPException(status_code=404, detail="No remediation plan is stored for this incident.")
    try:
        safe_request = request.model_copy(
            update={"reported_intervention": sanitize_memory_text(request.reported_intervention)}
        )
        result = IncidentVerifier().verify(plan, safe_request, reviewer_id=reviewer_id)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    recorded_at = datetime.now(UTC)
    reported_action = {
        "record_type": "human_reported_intervention",
        "action_id": request.action_id,
        "reported_by": reviewer_id,
        "reported_at": recorded_at.isoformat(),
        "description": safe_request.reported_intervention,
        "execution_confirmed_by_system": False,
    }
    try:
        saved = repository.record_manual_verification(
            str(incident_id),
            result=result.model_dump(mode="json"),
            reported_action=reported_action,
            recorded_at=recorded_at,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if not saved:
        raise HTTPException(status_code=404, detail="Incident record was not found.")
    return result


@router.get("/history", response_model=IncidentHistoryResponse, tags=["incidents"])
def list_incident_history(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None, max_length=200),
    priority: str | None = Query(default=None, pattern="^(P1|P2|P3|P4|UNASSESSED)$"),
    category: str | None = Query(default=None, max_length=64),
) -> IncidentHistoryResponse:
    try:
        repository = get_workflow().memory_repository
        if repository is None:
            return IncidentHistoryResponse(items=[], total=0, limit=limit, offset=offset)
        return repository.list_history(
            limit=limit,
            offset=offset,
            query=q,
            priority=priority,
            category=category,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
