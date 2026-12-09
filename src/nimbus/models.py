# SPDX-License-Identifier: Apache-2.0
"""Serialized report contract (schema 1.0.0) and normalized internal inputs."""
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION: Final = "1.0.0"


class State(StrEnum):
    PROPOSED = "PROPOSED"
    NO_CHANGE = "NO_CHANGE"
    REFUSED = "REFUSED"


class Impact(StrEnum):
    ADDITIVE = "ADDITIVE"      # plan shows only `create` of new sibling resources
    IN_PLACE = "IN_PLACE"      # plan shows only `update` of existing addresses
    MIGRATION = "MIGRATION"    # no drop-in fix exists; a guide replaces the patch


class Disruption(StrEnum):
    NONE = "NONE"
    MAINTENANCE_WINDOW = "MAINTENANCE_WINDOW"
    CLIENT_IMPACT = "CLIENT_IMPACT"


DISRUPTION_RANK = {Disruption.NONE: 0, Disruption.MAINTENANCE_WINDOW: 1, Disruption.CLIENT_IMPACT: 2}


class MatchBasis(StrEnum):
    LITERAL_NAME = "LITERAL_NAME"
    STATE_ID = "STATE_ID"
    SINGLETON = "SINGLETON"


@dataclass(frozen=True)
class NormalizedFinding:
    """One finding in any input format, reduced to the fields the engine reads (Prowler, class 2004)."""
    check_id: str
    check_result: str
    workflow_status: str | None
    resource_name: str
    resource_uid: str | None = None
    severity: str | None = None
    finding_uid: str | None = None
    region: str | None = None
    account_id: str | None = None
    resource_count: int = 1


class FindingRef(BaseModel):
    check_id: str
    check_result: str
    resource_name: str
    resource_uid: str | None = None
    finding_uid: str | None = None
    severity: str | None = None
    region: str | None = None

    @classmethod
    def of(cls, finding: NormalizedFinding) -> "FindingRef":
        return cls(
            check_id=finding.check_id, check_result=finding.check_result,
            resource_name=finding.resource_name, resource_uid=finding.resource_uid,
            finding_uid=finding.finding_uid, severity=finding.severity, region=finding.region,
        )


class Target(BaseModel):
    model_config = ConfigDict(frozen=True)
    terraform_address: str
    source_file: str
    module_path: str | None = None
    match_basis: MatchBasis


class PlannedAction(BaseModel):
    model_config = ConfigDict(frozen=True)
    address: str
    actions: list[str]


class Remediation(BaseModel):
    impact: Impact
    redeploy_required: bool = False
    disruption: Disruption = Disruption.NONE
    remote_overwrite: bool = False
    notes: list[str] = Field(default_factory=list)
    expected_plan: list[PlannedAction] = Field(default_factory=list)


class Result(BaseModel):
    finding: FindingRef
    rule_id: str | None = None
    status: State
    reason_code: str
    message: str
    target: Target | None = None
    remediation: Remediation | None = None
    artifacts: list[str] = Field(default_factory=list)


class Summary(BaseModel):
    findings_total: int = 0
    eligible: int = 0
    proposed: int = 0
    migration: int = 0
    no_change: int = 0
    refused: int = 0
    skipped_unsupported: int = 0


class Validation(BaseModel):
    syntax: Literal["NOT_RUN", "PASS", "FAIL", "UNAVAILABLE"] = "NOT_RUN"
    details: str = "Terraform CLI not invoked; patched sources were re-parsed and compared structurally."


@dataclass(frozen=True)
class Bundle:
    """In-memory artifacts; relative output path -> UTF-8 text. Never serialized."""
    files: dict[str, str]
    new_files: dict[str, str]  # root-relative path of each generated .tf -> content
    changes: dict[str, tuple[str, str]] = field(default_factory=dict)  # root-relative path -> (old, new)
    sources: dict[str, str] = field(default_factory=dict)  # every indexed source file, root-relative


class RemediationReport(BaseModel):
    schema_version: Literal["1.0.0"] = SCHEMA_VERSION
    status: State
    reason_code: str
    message: str
    summary: Summary = Field(default_factory=Summary)
    results: list[Result] = Field(default_factory=list)
    artifacts: list[str] = Field(default_factory=list)
    validation: Validation = Field(default_factory=Validation)
    caveats: list[str] = Field(default_factory=lambda: [
        "Patch not applied to AWS.",
        "Real-world resource-state and configuration drift are not checked.",
    ])
    # Internal payloads never extend the serialized report contract.
    bundle: Bundle | None = Field(default=None, exclude=True)
    exit_code: int = Field(default=0, exclude=True)

    def json_text(self) -> str:
        return self.model_dump_json(indent=2) + "\n"
