"""
AgentState — the shared state object threaded through every LangGraph node.

This is the single source of truth for everything the agent knows.
Every node receives it and returns a (possibly modified) copy.
An append-only audit_log field records every action for traceability.
"""

from __future__ import annotations

import datetime
from typing import Annotated, Any, Optional
from pydantic import BaseModel, ConfigDict, Field

from vuln_agent.models.vulnerability import (
    RemediationPlan,
    Vulnerability,
)


def _append(existing: list, new: list) -> list:
    """LangGraph reducer: extend rather than replace list fields."""
    return existing + new


class AuditEntry(BaseModel):
    timestamp: str = Field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat()
    )
    node: str
    action: str
    detail: Optional[str] = None
    success: bool = True


class ValidationResult(BaseModel):
    install_ok: Optional[bool] = None
    tests_ok: Optional[bool] = None
    build_ok: Optional[bool] = None
    lint_ok: Optional[bool] = None
    snyk_ok: Optional[bool] = None
    npm_audit_ok: Optional[bool] = None
    vulns_before: int = 0
    vulns_after: int = 0
    new_vulns_introduced: int = 0
    output: str = ""
    # Final Snyk check counters
    final_critical: int = 0
    final_high: int = 0
    final_total: int = 0


class AgentState(BaseModel):
    """
    Central state passed through the LangGraph workflow.

    ── Inputs (set before the graph runs) ────────────────────────────────────
    repo_path          : absolute local path to the target repository
    vuln_file_path     : path to Snyk CSV or JSON export
    base_branch        : branch to fork from and PR into (e.g. "main")
    github_repo        : "owner/repo" for GitHub API calls
    remote_name        : Git remote to push to (default "origin")
    auto_approve       : skip the human approval gate (use only in CI)

    ── Populated by the graph nodes ──────────────────────────────────────────
    """

    # ── Required inputs ───────────────────────────────────────────────────────
    repo_path: str = ""
    vuln_file_path: str = ""
    base_branch: str = "main"
    github_repo: str = ""         # "owner/repo"
    remote_name: str = "origin"
    auto_approve: bool = False

    # ── Phase 1 outputs ───────────────────────────────────────────────────────
    repo_valid: bool = False
    is_npm_project: bool = False
    package_json_path: Optional[str] = None
    lock_file_path: Optional[str] = None
    workspace_packages: list[str] = Field(default_factory=list)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    parse_errors: list[str] = Field(default_factory=list)
    has_test_script: bool = False
    has_build_script: bool = False
    has_lint_script: bool = False
    # Package-level safe upgrade targets from ``remediation.upgrade`` in the
    # Snyk JSON — maps package name → single version that resolves ALL vulns.
    snyk_safe_versions: dict[str, str] = Field(default_factory=dict)

    # ── Phase 2 outputs (analyzer) ────────────────────────────────────────────
    analyzed_vulnerabilities: list[Vulnerability] = Field(default_factory=list)

    # ── Phase 3 outputs (planner) ─────────────────────────────────────────────
    remediation_plan: Optional[RemediationPlan] = None

    # ── Phase 4 outputs (Git) ─────────────────────────────────────────────────
    fix_branch: Optional[str] = None
    git_clean: bool = False
    stashed_changes: bool = False

    # ── Phase 5 outputs (executor) ────────────────────────────────────────────
    changed_files: list[str] = Field(default_factory=list)
    applied_fixes: list[dict[str, Any]] = Field(default_factory=list)
    # Tracks whether the second-pass override attempt has already been made
    # so the workflow does not loop indefinitely.
    second_pass_attempted: bool = False
    # Package names with remaining high/critical vulns after first validation
    remaining_high_critical_pkgs: list[str] = Field(default_factory=list)

    # ── Phase 6 outputs (validator) ──────────────────────────────────────────
    validation: ValidationResult = Field(default_factory=ValidationResult)
    validation_passed: bool = False
    rollback_performed: bool = False

    # ── Phase 7 outputs (commit) ──────────────────────────────────────────────
    commit_sha: Optional[str] = None
    commit_message: Optional[str] = None

    # ── Phase 8 outputs (PR) ──────────────────────────────────────────────────
    pr_url: Optional[str] = None
    pr_number: Optional[int] = None

    # ── Phase 9 outputs (final snyk check) ───────────────────────────────────
    # Each entry is a dict with keys: package_name, installed_version, severity,
    # title, vuln_id, reason, suggested_action
    manual_intervention_items: list[dict[str, str]] = Field(default_factory=list)
    final_snyk_check_output: str = ""

    # ── Cross-cutting ─────────────────────────────────────────────────────────
    error: Optional[str] = None          # fatal error — stops the graph
    warnings: list[str] = Field(default_factory=list)
    audit_log: Annotated[list[AuditEntry], _append] = Field(default_factory=list)

    model_config = ConfigDict(arbitrary_types_allowed=True)

    def log(self, node: str, action: str, detail: str = "", success: bool = True) -> None:
        """Append an audit entry in-place (safe within a node)."""
        self.audit_log.append(
            AuditEntry(node=node, action=action, detail=detail, success=success)
        )

    def fail(self, node: str, message: str) -> "AgentState":
        """Mark the run as failed and log the reason."""
        self.error = message
        self.log(node, "FATAL_ERROR", message, success=False)
        return self
