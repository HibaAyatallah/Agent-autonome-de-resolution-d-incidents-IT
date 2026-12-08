from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from incident_response.remediation.models import ResourceMetric


class VerificationStatus(StrEnum):
    CONDITION_MET = "condition_met"
    CONDITION_NOT_MET = "condition_not_met"
    INCONCLUSIVE = "inconclusive"


class ResourceObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    observation_type: Literal["resource_metric"] = "resource_metric"
    metric: ResourceMetric
    value_percent: float = Field(ge=0, le=100)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class NetworkObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    observation_type: Literal["network_reachability"] = "network_reachability"
    target_name: str = Field(min_length=1, max_length=100)
    reachable: bool
    latency_ms: float | None = Field(default=None, ge=0)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class NetworkLatencyObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    observation_type: Literal["network_latency"] = "network_latency"
    target_name: str = Field(min_length=1, max_length=100)
    latency_ms: float = Field(ge=0)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


VerificationObservation = Annotated[
    ResourceObservation | NetworkObservation | NetworkLatencyObservation,
    Field(discriminator="observation_type"),
]


class ManualVerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action_id: str = Field(min_length=1, max_length=120)
    reported_intervention: str = Field(min_length=1, max_length=1000)
    observation: VerificationObservation


class VerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: UUID
    plan_id: UUID
    action_id: str
    status: VerificationStatus
    reviewer_id: str
    reported_intervention: str
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expected_condition: str
    observed_condition: str
    baseline: dict[str, str | int | float | bool | None]
    follow_up: VerificationObservation
    limitations: list[str] = Field(default_factory=list)
    incident_resolved: Literal[False] = False
