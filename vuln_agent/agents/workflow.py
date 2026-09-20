"""
vuln_agent/agents/workflow.py
─────────────────────────────
The LangGraph workflow graph.

Node map:
  validate_inputs
       ↓
  inspect_repository
       ↓
  parse_vulnerabilities
       ↓
  analyze_vulnerabilities
       ↓
  plan_remediation
       ↓
  [HUMAN APPROVAL INTERRUPT]
       ↓
  setup_git_branch
       ↓
  apply_fixes
       ↓
  validate_fixes
       ↓ (success / failure)
  commit_changes          rollback
       ↓
  push_and_create_pr
       ↓
  final_report

Every node:
  - Receives AgentState
  - Returns a dict of state updates (LangGraph merges them)
  - Logs actions to state.audit_log
  - Sets state.error on fatal failures (which routes to END)
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Literal, Optional, cast

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

from vuln_agent.config.settings import AgentConfig
from vuln_agent.models.state import AgentState, AuditEntry, ValidationResult
from vuln_agent.models.vulnerability import RemediationAction
from vuln_agent.tools import (
    analyzer as analyzer_tool,
    executor as executor_tool,
    git_manager,
    parser as parser_tool,
    planner as planner_tool,
    pr_manager,
    repo_inspector,
    validator as validator_tool,
)
from vuln_agent.prompts.templates import (
    GENERATE_COMMIT_MESSAGE_USER,
    GENERATE_PR_DESCRIPTION_USER,
)

logger = logging.getLogger(__name__)


def _get_agent_config(config: RunnableConfig) -> AgentConfig:
    configurable = config.get("configurable") if isinstance(config, dict) else None
    if isinstance(configurable, dict) and "agent_config" in configurable:
        return cast(AgentConfig, configurable["agent_config"])
    from vuln_agent.config.settings import get_config
    return get_config()


# ── Node implementations ──────────────────────────────────────────────────────


def node_validate_inputs(state: AgentState) -> dict:
    """
    Validate that all required inputs are present before doing any work.
    Fast-fail with clear error messages.
    """
    errors = []

    if not state.repo_path:
        errors.append("repo_path is required")
    if not state.vuln_file_path:
        errors.append("vuln_file_path is required")
    if not state.base_branch:
        errors.append("base_branch is required")
    # github_repo is optional — PR creation is skipped gracefully when not set.
    if state.github_repo and "/" not in state.github_repo:
        errors.append("github_repo must be in 'owner/repo' format")

    vuln_path = Path(state.vuln_file_path) if state.vuln_file_path else None
    if vuln_path and not vuln_path.exists():
        errors.append(f"Vulnerability file not found: {state.vuln_file_path}")

    repo_path = Path(state.repo_path) if state.repo_path else None
    if repo_path and not repo_path.exists():
        errors.append(f"Repository path not found: {state.repo_path}")

    if errors:
        return {
            "error": "Input validation failed:\n" + "\n".join(f"  - {e}" for e in errors),
            "audit_log": [AuditEntry(
                node="validate_inputs",
                action="INPUT_VALIDATION_FAILED",
                detail=str(errors),
                success=False,
            )],
        }

    return {
        "audit_log": [AuditEntry(
            node="validate_inputs",
            action="INPUT_VALIDATION_PASSED",
            detail=f"repo={state.repo_path}, vulns={state.vuln_file_path}",
        )],
    }


def node_inspect_repository(state: AgentState) -> dict:
    """Phase 1: Inspect the repository structure."""
    logger.info("Inspecting repository: %s", state.repo_path)

    info = repo_inspector.inspect_repository(state.repo_path)

    if info.errors:
        return {
            "error": "Repository inspection failed:\n" + "\n".join(info.errors),
            "audit_log": [AuditEntry(
                node="inspect_repository",
                action="REPO_INSPECTION_FAILED",
                detail=str(info.errors),
                success=False,
            )],
        }

    logger.info(repo_inspector.repo_info_summary(info))

    workspace_paths = [str(p) for p in info.workspace_packages]

    return {
        "repo_valid": info.is_git and info.is_npm,
        "is_npm_project": info.is_npm,
        "package_json_path": str(info.package_json_path) if info.package_json_path else None,
        "lock_file_path": str(info.package_lock_path) if info.package_lock_path else None,
        "workspace_packages": workspace_paths,
        "warnings": info.warnings,
        "git_clean": info.working_tree_clean,
        # Persist script flags so later nodes don't need to re-inspect the repo.
        "has_test_script": info.has_test_script,
        "has_build_script": info.has_build_script,
        "has_lint_script": info.has_lint_script,
        "audit_log": [AuditEntry(
            node="inspect_repository",
            action="REPO_INSPECTED",
            detail=f"npm={info.is_npm}, monorepo={info.is_monorepo}, "
                   f"clean={info.working_tree_clean}, branch={info.current_branch}",
        )],
    }


def node_parse_vulnerabilities(state: AgentState) -> dict:
    """Phase 1 continued: Parse the Snyk/npm audit vulnerability file."""
    logger.info("Parsing vulnerability file: %s", state.vuln_file_path)

    vulns, errors, safe_versions = parser_tool.parse_vulnerabilities(state.vuln_file_path)
    vulns = parser_tool.deduplicate_vulnerabilities(vulns)

    if not vulns and errors:
        return {
            "error": "Failed to parse vulnerability file:\n" + "\n".join(errors),
            "parse_errors": errors,
            "audit_log": [AuditEntry(
                node="parse_vulnerabilities",
                action="PARSE_FAILED",
                detail=str(errors),
                success=False,
            )],
        }

    if not vulns:
        logger.info("No vulnerabilities found in file — nothing to do")
        return {
            "vulnerabilities": [],
            "snyk_safe_versions": {},
            "audit_log": [AuditEntry(
                node="parse_vulnerabilities",
                action="NO_VULNERABILITIES_FOUND",
                detail="Vulnerability file is empty or all records were filtered",
            )],
        }

    logger.info("Parsed %d vulnerabilities", len(vulns))
    if safe_versions:
        logger.info(
            "Snyk safe upgrade targets: %s",
            ", ".join(f"{p}@{v}" for p, v in safe_versions.items()),
        )
    for v in vulns[:5]:
        logger.info("  %s", v.summary())

    return {
        "vulnerabilities": vulns,
        "snyk_safe_versions": safe_versions,
        "parse_errors": errors,
        "audit_log": [AuditEntry(
            node="parse_vulnerabilities",
            action="VULNERABILITIES_PARSED",
            detail=f"count={len(vulns)}, parse_errors={len(errors)}, safe_version_packages={len(safe_versions)}",
        )],
    }


def node_analyze_vulnerabilities(state: AgentState, config: RunnableConfig) -> dict:
    """Phase 2: LLM-assisted vulnerability analysis."""
    if not state.vulnerabilities:
        return {
            "analyzed_vulnerabilities": [],
            "audit_log": [AuditEntry(
                node="analyze_vulnerabilities",
                action="SKIPPED",
                detail="No vulnerabilities to analyze",
            )],
        }

    agent_config = _get_agent_config(config)
    llm = agent_config.get_llm()

    # The repo was already inspected in node_inspect_repository; we only need
    # dependency maps here (parsed from package.json — no subprocess cost).
    repo_info = repo_inspector.inspect_repository(state.repo_path)
    analyzed = analyzer_tool.analyze_vulnerabilities(
        state.vulnerabilities,
        repo_info,
        llm,
        safe_versions=state.snyk_safe_versions,
    )

    manual_count = sum(
        1 for v in analyzed
        if v.remediation_action == RemediationAction.MANUAL_REVIEW
    )
    auto_count = len(analyzed) - manual_count

    return {
        "analyzed_vulnerabilities": analyzed,
        "audit_log": [AuditEntry(
            node="analyze_vulnerabilities",
            action="ANALYSIS_COMPLETE",
            detail=f"total={len(analyzed)}, automatable={auto_count}, manual={manual_count}",
        )],
    }


def node_plan_remediation(state: AgentState, config: RunnableConfig) -> dict:
    """Phase 3: Build the remediation plan."""
    agent_config = _get_agent_config(config)
    llm = agent_config.get_llm()

    plan = planner_tool.build_remediation_plan(
        state.analyzed_vulnerabilities,
        llm=llm,
    )

    logger.info("\n%s", plan.summary_table())

    return {
        "remediation_plan": plan,
        "audit_log": [AuditEntry(
            node="plan_remediation",
            action="PLAN_CREATED",
            detail=(
                f"items={len(plan.items)}, "
                f"auto_fixable={plan.auto_fixable}, "
                f"manual={plan.manual_review_required}"
            ),
        )],
    }


def node_human_approval(state: AgentState) -> dict:
    """
    Human approval gate.

    In LangGraph, this node is used as an interrupt point.
    When the graph is compiled with interrupt_before=["human_approval"],
    execution pauses here and the human can inspect state.remediation_plan,
    modify it if needed, then resume with graph.update_state() + graph.stream().

    In auto_approve mode (CI/CD), this node is a no-op pass-through.
    """
    if state.auto_approve:
        logger.info("Auto-approve mode: skipping human approval gate")
        plan = state.remediation_plan
        if plan:
            plan.approved = True
        return {
            "remediation_plan": plan,
            "audit_log": [AuditEntry(
                node="human_approval",
                action="AUTO_APPROVED",
                detail="auto_approve=True; human gate bypassed",
            )],
        }

    # In interactive mode, the graph should be interrupted before this node.
    # If we reach here without interrupt, it means the user ran without interrupts.
    logger.warning(
        "Human approval gate reached without interrupt. "
        "Set auto_approve=True or compile graph with interrupt_before=['human_approval']"
    )
    plan = state.remediation_plan
    if plan:
        plan.approved = True
    return {
        "remediation_plan": plan,
        "audit_log": [AuditEntry(
            node="human_approval",
            action="APPROVAL_BYPASSED",
            detail="No interrupt configured; proceeding",
        )],
    }


def node_setup_git_branch(state: AgentState, config: RunnableConfig) -> dict:
    """Phase 4: Prepare Git branch for fixes."""
    agent_config = _get_agent_config(config)
    repo_path = Path(state.repo_path)
    base_branch = state.base_branch
    remote = state.remote_name

    updates: dict = {}
    log_entries: list[AuditEntry] = []

    try:
        # Verify repo
        git_manager.verify_repo(repo_path, base_branch)

        # Handle dirty working tree
        stashed = False
        if not git_manager.is_working_tree_clean(repo_path):
            if agent_config.allow_dirty_tree:
                stashed = git_manager.stash_changes(repo_path)
                log_entries.append(AuditEntry(
                    node="setup_git_branch",
                    action="STASHED_CHANGES",
                    detail="Uncommitted changes stashed",
                ))
            else:
                return {
                    "error": "Working tree is dirty. Commit or stash changes before running the agent, "
                             "or set ALLOW_DIRTY_TREE=true.",
                    "audit_log": [AuditEntry(
                        node="setup_git_branch",
                        action="DIRTY_TREE_REJECTED",
                        success=False,
                    )],
                }

        # Fetch remote
        git_manager.fetch_remote(repo_path, remote)
        log_entries.append(AuditEntry(
            node="setup_git_branch",
            action="FETCHED_REMOTE",
            detail=f"remote={remote}",
        ))

        # Update base branch
        git_manager.update_base_branch(repo_path, base_branch, remote)

        # Generate and create fix branch
        branch_name = git_manager.generate_branch_name(repo_path)
        git_manager.create_fix_branch(repo_path, branch_name, base_branch)
        log_entries.append(AuditEntry(
            node="setup_git_branch",
            action="BRANCH_CREATED",
            detail=f"branch={branch_name}, base={base_branch}",
        ))

        updates.update({
            "fix_branch": branch_name,
            "git_clean": True,
            "stashed_changes": stashed,
        })

    except git_manager.GitError as exc:
        return {
            "error": f"Git setup failed: {exc}",
            "audit_log": [AuditEntry(
                node="setup_git_branch",
                action="GIT_SETUP_FAILED",
                detail=str(exc),
                success=False,
            )],
        }

    updates["audit_log"] = log_entries
    return updates


def node_apply_fixes(state: AgentState) -> dict:
    """Phase 5: Apply the approved remediation plan."""
    if not state.remediation_plan or not state.remediation_plan.approved:
        return {
            "error": "Remediation plan has not been approved. Cannot apply fixes.",
            "audit_log": [AuditEntry(
                node="apply_fixes",
                action="PLAN_NOT_APPROVED",
                success=False,
            )],
        }

    repo_root = Path(state.repo_path)
    pkg_path = Path(state.package_json_path) if state.package_json_path else repo_root / "package.json"

    result = executor_tool.execute_remediation_plan(
        state.remediation_plan.items,
        repo_root,
        pkg_path,
    )

    applied_fixes_dicts = [
        {
            "package": f.package_name,
            "action": f.action,
            "old_version": f.old_version,
            "new_version": f.new_version,
            "file": f.file_changed,
            "vuln_ids": f.vulnerability_ids,
            "success": f.success,
            "error": f.error,
        }
        for f in result.applied
    ]

    log_entries = [
        AuditEntry(
            node="apply_fixes",
            action="FIXES_APPLIED",
            detail=(
                f"applied={sum(1 for f in result.applied if f.success)}, "
                f"failed={sum(1 for f in result.applied if not f.success)}, "
                f"skipped={len(result.skipped)}, "
                f"files={result.changed_files}"
            ),
            success=result.all_successful,
        )
    ]

    if result.errors:
        log_entries.append(AuditEntry(
            node="apply_fixes",
            action="FIX_ERRORS",
            detail="; ".join(result.errors),
            success=False,
        ))

    return {
        "changed_files": result.changed_files,
        "applied_fixes": applied_fixes_dicts,
        "warnings": result.errors,
        "audit_log": log_entries,
    }


def node_validate_fixes(state: AgentState, config: RunnableConfig) -> dict:
    """Phase 6: Validate the applied fixes."""
    agent_config = _get_agent_config(config)
    repo_path = Path(state.repo_path)

    # Build expected_versions from the approved plan items so the validator can
    # confirm the actual installed versions satisfy the targets.
    expected_versions: dict[str, str] = {}
    if state.remediation_plan:
        for item in state.remediation_plan.items:
            if item.target_version and item.action not in (
                "manual_review", "no_fix_available", "already_fixed", "replace_package"
            ):
                expected_versions[item.package_name] = item.target_version

    # Use the script flags captured during node_inspect_repository instead of
    # re-running the full repo inspection (avoids repeated subprocess calls).
    full_result = validator_tool.run_full_validation(
        repo_path=repo_path,
        original_vulns=state.vulnerabilities,
        has_test_script=state.has_test_script and agent_config.run_tests,
        has_build_script=state.has_build_script and agent_config.run_build,
        has_lint_script=state.has_lint_script and agent_config.run_lint,
        run_snyk=agent_config.run_snyk_rescan,
        run_audit=agent_config.run_npm_audit,
        snyk_output_path=Path(state.vuln_file_path).parent / "rescan_result.json",
        expected_versions=expected_versions or None,
    )

    def _step_result(name: str) -> Optional[bool]:
        """Return True/False if the step ran, or None if it was skipped."""
        for s in full_result.steps:
            if s.name == name:
                return s.passed
        return None

    validation_model = ValidationResult(
        install_ok=_step_result("install"),
        tests_ok=_step_result("tests"),
        build_ok=_step_result("build"),
        lint_ok=_step_result("lint"),
        snyk_ok=_step_result("snyk_rescan"),
        npm_audit_ok=_step_result("audit"),
        vulns_before=full_result.vulns_before,
        vulns_after=full_result.vulns_after,
        new_vulns_introduced=full_result.new_vulns_introduced,
        output=full_result.summary,
    )

    logger.info("\nValidation results:\n%s", full_result.summary)

    # Log the output of every failing step so the cause is visible in the console
    for step in full_result.steps:
        if not step.passed and step.output:
            logger.warning(
                "Validation step '%s' failed:\n%s",
                step.name,
                step.output[:3000],
            )

    return {
        "validation": validation_model,
        "validation_passed": full_result.passed,
        # Carry the remaining high/critical package names into state so the
        # second-pass node can look up safe versions for them.
        "remaining_high_critical_pkgs": list({
            # extract package name from "pkg@ver [sev] title" strings
            d.split("@")[0] for d in full_result.remaining_high_critical
        }),
        "audit_log": [AuditEntry(
            node="validate_fixes",
            action="VALIDATION_COMPLETE",
            detail=(
                f"passed={full_result.passed}, "
                f"critical={full_result.critical_after}, "
                f"high={full_result.high_after}, "
                f"new_vulns={full_result.new_vulns_introduced}"
            ),
            success=full_result.passed,
        )],
    }


def node_second_pass_overrides(state: AgentState, config: RunnableConfig) -> dict:
    """
    Second-pass remediation node.

    After the first validate_fixes run, if high/critical vulnerabilities still
    remain, this node bulk-applies npm overrides for every affected package
    using the Snyk-recommended safe version from snyk_safe_versions.

    The graph routes here only once (second_pass_attempted gate) so we never
    loop more than one extra round.
    """
    repo_root = Path(state.repo_path)
    pkg_path = Path(state.package_json_path) if state.package_json_path else repo_root / "package.json"

    # Build the override map: remaining pkg → Snyk safe version
    remaining_pkgs: list[str] = getattr(state, "remaining_high_critical_pkgs", [])
    safe_versions: dict[str, str] = state.snyk_safe_versions

    overrides_to_apply: dict[str, str] = {}
    for pkg in remaining_pkgs:
        if pkg in safe_versions:
            overrides_to_apply[pkg] = safe_versions[pkg]
        else:
            logger.warning(
                "Second-pass: no safe version known for %s — cannot override", pkg
            )

    if not overrides_to_apply:
        logger.info("Second-pass: nothing to override — marking second_pass_attempted=True")
        return {
            "second_pass_attempted": True,
            "audit_log": [AuditEntry(
                node="second_pass_overrides",
                action="SKIPPED",
                detail="No packages with known safe versions to override",
            )],
        }

    logger.info(
        "Second-pass overrides: %s",
        ", ".join(f"{p}@{v}" for p, v in overrides_to_apply.items()),
    )

    result = executor_tool.apply_npm_overrides_for_packages(
        overrides_to_apply, pkg_path, repo_root
    )

    applied_fixes_dicts = [
        {
            "package": f.package_name,
            "action": f.action,
            "old_version": f.old_version,
            "new_version": f.new_version,
            "file": f.file_changed,
            "vuln_ids": f.vulnerability_ids,
            "success": f.success,
            "error": f.error,
        }
        for f in result.applied
    ]

    return {
        "second_pass_attempted": True,
        "changed_files": result.changed_files,
        "applied_fixes": applied_fixes_dicts,
        "audit_log": [AuditEntry(
            node="second_pass_overrides",
            action="OVERRIDES_APPLIED",
            detail=(
                f"applied={sum(1 for f in result.applied if f.success)}, "
                f"failed={sum(1 for f in result.applied if not f.success)}, "
                f"packages={list(overrides_to_apply.keys())}"
            ),
            success=result.all_successful,
        )],
    }


def node_rollback(state: AgentState) -> dict:
    """Rollback node: undo agent changes when validation fails."""
    logger.warning("Validation failed — rolling back changes")
    repo_path = Path(state.repo_path)

    try:
        if state.fix_branch and state.base_branch:
            git_manager.rollback_to_branch(
                repo_path,
                state.fix_branch,
                state.base_branch,
                had_stash=state.stashed_changes,
            )
        elif state.stashed_changes:
            git_manager.pop_stash(repo_path)

    except git_manager.GitError as exc:
        return {
            "rollback_performed": False,
            "error": f"Rollback failed: {exc}. Manual intervention required.",
            "audit_log": [AuditEntry(
                node="rollback",
                action="ROLLBACK_FAILED",
                detail=str(exc),
                success=False,
            )],
        }

    return {
        "rollback_performed": True,
        "error": (
            "Validation failed. Changes have been rolled back. "
            f"Branch '{state.fix_branch}' has been deleted. "
            "Review the validation output and fix issues manually."
        ),
        "audit_log": [AuditEntry(
            node="rollback",
            action="ROLLBACK_COMPLETE",
            detail=f"fix_branch={state.fix_branch} deleted",
        )],
    }


def node_commit_changes(state: AgentState, config: RunnableConfig) -> dict:
    """Phase 7: Stage and commit the changes."""
    agent_config = _get_agent_config(config)
    llm = agent_config.get_llm()
    repo_path = Path(state.repo_path)

    if not state.changed_files:
        return {
            "error": "No files changed — nothing to commit",
            "audit_log": [AuditEntry(
                node="commit_changes",
                action="NOTHING_TO_COMMIT",
                success=False,
            )],
        }

    # Generate commit message with LLM
    from langchain_core.messages import HumanMessage

    plan_summary = state.remediation_plan.summary_table() if state.remediation_plan else ""
    packages_changed = "\n".join(
        f"  {f['package']}: {f['old_version']} → {f['new_version']}"
        for f in state.applied_fixes
        if f.get("success")
    )

    try:
        response = llm.invoke([
            HumanMessage(content=GENERATE_COMMIT_MESSAGE_USER.format(
                plan_summary=plan_summary,
                packages_changed=packages_changed,
            ))
        ])
        commit_message = str(response.content).strip()
    except Exception as exc:
        logger.warning("LLM commit message generation failed: %s", exc)
        commit_message = "fix: remediate npm dependency vulnerabilities\n\nAutomated security fix by vuln-agent"

    try:
        git_manager.stage_files(repo_path, state.changed_files)
        sha = git_manager.create_commit(repo_path, commit_message)
    except git_manager.GitError as exc:
        return {
            "error": f"Commit failed: {exc}",
            "audit_log": [AuditEntry(
                node="commit_changes",
                action="COMMIT_FAILED",
                detail=str(exc),
                success=False,
            )],
        }

    return {
        "commit_sha": sha,
        "commit_message": commit_message,
        "audit_log": [AuditEntry(
            node="commit_changes",
            action="COMMITTED",
            detail=f"sha={sha}, files={state.changed_files}",
        )],
    }


def node_final_snyk_check(state: AgentState, config: RunnableConfig) -> dict:
    """
    Phase 7b: Run a definitive `snyk test --json` after the commit is made.

    This is the authoritative check — it tells the user exactly what remains,
    why each item was not auto-fixed, and what manual action is needed.
    The result is included in the PR description and final report.
    """
    agent_config = _get_agent_config(config)
    repo_path = Path(state.repo_path)

    # Derive a sensible output path next to the original vuln file
    snyk_out = Path(state.vuln_file_path).parent / "snyk-final-check.json"

    check = validator_tool.run_final_snyk_check(
        repo_path=repo_path,
        output_path=snyk_out,
        analyzed_vulns=state.analyzed_vulnerabilities,
    )

    # Build the human-readable intervention report
    intervention_report = check.format_manual_intervention_report()

    # Convert dataclass items to plain dicts for state serialisation
    items_as_dicts = [
        {
            "package_name": it.package_name,
            "installed_version": it.installed_version,
            "severity": it.severity,
            "title": it.title,
            "vuln_id": it.vuln_id,
            "reason": it.reason,
            "suggested_action": it.suggested_action,
        }
        for it in check.manual_intervention_items
    ]

    # Log prominently so the user sees it in the console
    if check.snyk_available:
        if check.clean:
            logger.info(
                "\n✅ Final Snyk check: CLEAN — 0 vulnerabilities remaining\n"
            )
        else:
            severity_line = (
                f"critical={check.critical_remaining}, "
                f"high={check.high_remaining}, "
                f"medium={check.medium_remaining}, "
                f"low={check.low_remaining}"
            )
            logger.warning(
                "\n⚠  Final Snyk check: %d vulnerabilities remaining (%s)\n%s",
                check.total_remaining,
                severity_line,
                intervention_report,
            )
    else:
        logger.warning("\n⚠  Final Snyk check skipped: %s\n", check.error)

    # Update validation counters with final check numbers
    updated_validation = state.validation.model_copy(update={
        "final_critical": check.critical_remaining,
        "final_high": check.high_remaining,
        "final_total": check.total_remaining,
    }) if state.validation else state.validation

    return {
        "manual_intervention_items": items_as_dicts,
        "final_snyk_check_output": intervention_report,
        "validation": updated_validation,
        "audit_log": [AuditEntry(
            node="final_snyk_check",
            action="SNYK_CHECK_COMPLETE",
            detail=(
                f"total={check.total_remaining}, "
                f"critical={check.critical_remaining}, "
                f"high={check.high_remaining}, "
                f"manual_items={len(items_as_dicts)}, "
                f"snyk_available={check.snyk_available}"
            ),
            success=check.clean or not check.snyk_available,
        )],
    }


def node_push_and_create_pr(state: AgentState, config: RunnableConfig) -> dict:
    """Phase 8: Push the branch and create the GitHub PR."""
    agent_config = _get_agent_config(config)
    llm = agent_config.get_llm()
    repo_path = Path(state.repo_path)
    fix_branch = state.fix_branch or ""

    if not fix_branch:
        return {
            "error": "No fix branch specified — cannot push",
            "audit_log": [AuditEntry(
                node="push_and_create_pr",
                action="PUSH_FAILED",
                detail="Missing fix_branch",
                success=False,
            )],
        }

    # Push branch
    try:
        git_manager.push_branch(repo_path, fix_branch, state.remote_name)
    except git_manager.GitError as exc:
        return {
            "error": f"Push failed: {exc}",
            "audit_log": [AuditEntry(
                node="push_and_create_pr",
                action="PUSH_FAILED",
                detail=str(exc),
                success=False,
            )],
        }

    if not state.remediation_plan:
        return {
            "error": "No remediation plan available — cannot create PR",
            "audit_log": [AuditEntry(
                node="push_and_create_pr",
                action="PR_CREATION_FAILED",
                detail="Missing remediation_plan",
                success=False,
            )],
        }

    # Generate PR description with LLM
    from langchain_core.messages import HumanMessage

    val = state.validation
    validation_summary = val.output if val else ""
    risks = "\n".join(
        f"  - {item.package_name}: {item.notes}"
        for item in (state.remediation_plan.items if state.remediation_plan else [])
        if item.breaking_change_risk
    ) or "None identified"

    # Build manual intervention section for the PR
    if state.manual_intervention_items:
        mi_lines = ["The following vulnerabilities could not be auto-fixed:\n"]
        for it in state.manual_intervention_items:
            sev = it["severity"].upper()
            mi_lines.append(
                f"- **[{sev}] {it['package_name']}@{it['installed_version']}** — "
                f"{it['title']}\n"
                f"  - Reason: {it['reason']}\n"
                f"  - Action: {it['suggested_action']}"
            )
        manual_intervention_text = "\n".join(mi_lines)
    else:
        manual_intervention_text = "None — all high/critical vulnerabilities were resolved automatically."

    pr_description = None
    try:
        response = llm.invoke([
            HumanMessage(content=GENERATE_PR_DESCRIPTION_USER.format(
                repo_name=state.github_repo,
                base_branch=state.base_branch,
                fix_branch=fix_branch,
                plan_summary=state.remediation_plan.summary_table() if state.remediation_plan else "",
                vulns_before=val.vulns_before if val else 0,
                vulns_after=val.final_total if val else 0,
                vulns_fixed=max(0, (val.vulns_before or 0) - (val.final_total or 0)) if val else 0,
                vulns_remaining=val.final_total if val else 0,
                critical_remaining=val.final_critical if val else 0,
                high_remaining=val.final_high if val else 0,
                new_vulns=val.new_vulns_introduced if val else 0,
                validation_summary=validation_summary,
                risks=risks,
                manual_intervention=manual_intervention_text,
            ))
        ])
        pr_description = str(response.content).strip()
    except Exception as exc:
        logger.warning("LLM PR description generation failed: %s — using template", exc)

    # Create PR
    try:
        pr_url, pr_number = pr_manager.create_pull_request(
            github_repo=state.github_repo,
            fix_branch=fix_branch,
            base_branch=state.base_branch,
            plan=state.remediation_plan,
            validation=validator_tool.FullValidationResult(
                vulns_before=state.validation.vulns_before if state.validation else 0,
                vulns_after=state.validation.vulns_after if state.validation else 0,
                new_vulns_introduced=state.validation.new_vulns_introduced if state.validation else 0,
            ),
            pr_description=pr_description,
            draft=agent_config.create_draft_pr,
        )
    except pr_manager.GitHubError as exc:
        return {
            "error": f"PR creation failed: {exc}",
            "audit_log": [AuditEntry(
                node="push_and_create_pr",
                action="PR_CREATION_FAILED",
                detail=str(exc),
                success=False,
            )],
        }

    return {
        "pr_url": pr_url,
        "pr_number": pr_number,
        "audit_log": [AuditEntry(
            node="push_and_create_pr",
            action="PR_CREATED",
            detail=f"pr_url={pr_url}, pr_number={pr_number}",
        )],
    }


def node_final_report(state: AgentState) -> dict:
    """Generate the final audit report."""
    val = state.validation
    fixed = max(0, (val.vulns_before if val else 0) - (val.vulns_after if val else 0))

    lines = [
        "",
        "═" * 70,
        "  VULNERABILITY REMEDIATION AGENT — FINAL REPORT",
        "═" * 70,
        "",
        f"  Repository   : {state.repo_path}",
        f"  Fix branch   : {state.fix_branch or 'N/A'}",
        f"  Commit SHA   : {state.commit_sha or 'N/A'}",
        f"  PR URL       : {state.pr_url or 'N/A'}",
        "",
        "  Vulnerability Summary",
        "  " + "─" * 40,
        f"  Total parsed  : {len(state.vulnerabilities)}",
        f"  Analyzed      : {len(state.analyzed_vulnerabilities)}",
        f"  Auto-fixed    : {fixed}",
        f"  Remaining     : {val.vulns_after if val else 'unknown'}",
        f"  New introduced: {val.new_vulns_introduced if val else 0}",
    ]

    # Final Snyk check section
    if val and (val.final_critical > 0 or val.final_high > 0):
        lines += [
            "",
            f"  ⚠  Final Snyk check: {val.final_critical} critical, "
            f"{val.final_high} high still present",
        ]
    elif val and val.final_total == 0 and state.final_snyk_check_output:
        lines.append("  ✓ Final Snyk check: 0 vulnerabilities remaining")

    lines += [
        "",
        "  Validation",
        "  " + "─" * 40,
        val.output if val else "  Not run",
    ]

    # Manual intervention section — always shown when non-empty
    if state.manual_intervention_items:
        lines += [
            "",
            "  Manual Intervention Required",
            "  " + "─" * 40,
            state.final_snyk_check_output,
        ]
    elif state.final_snyk_check_output:
        lines += [
            "",
            "  Final Snyk Check",
            "  " + "─" * 40,
            state.final_snyk_check_output,
        ]

    lines += [
        "",
        "  Audit Log",
        "  " + "─" * 40,
    ]

    for entry in state.audit_log:
        icon = "✓" if entry.success else "✗"
        lines.append(f"  {icon} [{entry.timestamp}] {entry.node}: {entry.action}")
        if entry.detail:
            lines.append(f"      {entry.detail}")

    lines.extend([
        "",
        "═" * 70,
        "",
    ])

    report = "\n".join(lines)
    logger.info(report)

    return {
        "audit_log": [AuditEntry(
            node="final_report",
            action="REPORT_GENERATED",
            detail=f"pr_url={state.pr_url}",
        )],
    }


# ── Routing functions (conditional edges) ────────────────────────────────────


def route_after_validate_inputs(state: AgentState) -> str:
    return END if state.error else "inspect_repository"


def route_after_inspect(state: AgentState) -> str:
    if state.error or not state.repo_valid:
        return END
    return "parse_vulnerabilities"


def route_after_parse(state: AgentState) -> str:
    if state.error:
        return END
    if not state.vulnerabilities:
        return END  # No vulnerabilities = nothing to do, exit cleanly
    return "analyze_vulnerabilities"


def route_after_analyze(state: AgentState) -> str:
    return END if state.error else "plan_remediation"


def route_after_plan(state: AgentState) -> str:
    return END if state.error else "human_approval"


def route_after_approval(state: AgentState) -> str:
    if state.error:
        return END
    if not state.remediation_plan or not state.remediation_plan.approved:
        return END
    return "setup_git_branch"


def route_after_git_setup(state: AgentState) -> str:
    return END if state.error else "apply_fixes"


def route_after_apply(state: AgentState) -> str:
    return END if state.error else "validate_fixes"


def route_after_validate(
    state: AgentState,
) -> Literal["commit_changes", "second_pass_overrides", "rollback"]:
    if state.validation_passed:
        return "commit_changes"
    # If high/critical vulns remain AND we haven't tried the second pass yet,
    # route to the override node for another attempt.
    if (
        not state.second_pass_attempted
        and state.remaining_high_critical_pkgs
    ):
        return "second_pass_overrides"
    return "rollback"


def route_after_second_pass(state: AgentState) -> str:
    """After second-pass overrides, always re-validate."""
    return "validate_fixes"


def route_after_rollback(state: AgentState) -> str:
    return END


def route_after_commit(state: AgentState) -> str:
    return END if state.error else "final_snyk_check"


def route_after_final_snyk_check(state: AgentState) -> str:
    """Final Snyk check always proceeds to push — it's informational only."""
    return "push_and_create_pr"


def route_after_pr(state: AgentState) -> Literal["final_report"]:
    return "final_report"


# ── Graph builder ─────────────────────────────────────────────────────────────


def build_graph(interrupt_for_approval: bool = True) -> CompiledStateGraph:
    """
    Build and return the compiled LangGraph workflow.

    Parameters:
        interrupt_for_approval : If True (default), the graph pauses before
                                 the human_approval node. Set False only for
                                 fully automated CI runs with auto_approve=True.
    """
    builder = StateGraph(AgentState)

    # Register nodes
    builder.add_node("validate_inputs", node_validate_inputs)
    builder.add_node("inspect_repository", node_inspect_repository)
    builder.add_node("parse_vulnerabilities", node_parse_vulnerabilities)
    builder.add_node("analyze_vulnerabilities", node_analyze_vulnerabilities)
    builder.add_node("plan_remediation", node_plan_remediation)
    builder.add_node("human_approval", node_human_approval)
    builder.add_node("setup_git_branch", node_setup_git_branch)
    builder.add_node("apply_fixes", node_apply_fixes)
    builder.add_node("validate_fixes", node_validate_fixes)
    builder.add_node("second_pass_overrides", node_second_pass_overrides)
    builder.add_node("rollback", node_rollback)
    builder.add_node("commit_changes", node_commit_changes)
    builder.add_node("final_snyk_check", node_final_snyk_check)
    builder.add_node("push_and_create_pr", node_push_and_create_pr)
    builder.add_node("final_report", node_final_report)

    # Entry point
    builder.add_edge(START, "validate_inputs")

    # Conditional edges
    builder.add_conditional_edges("validate_inputs", route_after_validate_inputs)
    builder.add_conditional_edges("inspect_repository", route_after_inspect)
    builder.add_conditional_edges("parse_vulnerabilities", route_after_parse)
    builder.add_conditional_edges("analyze_vulnerabilities", route_after_analyze)
    builder.add_conditional_edges("plan_remediation", route_after_plan)
    builder.add_conditional_edges("human_approval", route_after_approval)
    builder.add_conditional_edges("setup_git_branch", route_after_git_setup)
    builder.add_conditional_edges("apply_fixes", route_after_apply)
    builder.add_conditional_edges("validate_fixes", route_after_validate)
    builder.add_conditional_edges("second_pass_overrides", route_after_second_pass)
    builder.add_conditional_edges("rollback", route_after_rollback)
    builder.add_conditional_edges("commit_changes", route_after_commit)
    builder.add_conditional_edges("final_snyk_check", route_after_final_snyk_check)
    builder.add_conditional_edges("push_and_create_pr", route_after_pr)
    builder.add_edge("final_report", END)

    # Compile with memory checkpointer for state persistence + resumability
    serializer = JsonPlusSerializer(
        allowed_msgpack_modules=[
            ("vuln_agent.models.state", "AuditEntry"),
            ("vuln_agent.models.state", "ValidationResult"),
            ("vuln_agent.models.state", "AgentState"),
            ("vuln_agent.models.vulnerability", "Vulnerability"),
            ("vuln_agent.models.vulnerability", "RemediationPlan"),
            ("vuln_agent.models.vulnerability", "RemediationPlanItem"),
            ("vuln_agent.models.vulnerability", "Severity"),
            ("vuln_agent.models.vulnerability", "DependencyType"),
            ("vuln_agent.models.vulnerability", "RemediationAction"),
            ("vuln_agent.models.vulnerability", "ConfidenceLevel"),
        ]
    )
    checkpointer = MemorySaver(serde=serializer)

    interrupt_nodes = ["human_approval"] if interrupt_for_approval else []

    return builder.compile(
        checkpointer=checkpointer,
        interrupt_before=interrupt_nodes,
    )
