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
from typing import Literal

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from langgraph.checkpoint.memory import MemorySaver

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
    if not state.github_repo:
        errors.append("github_repo is required (format: owner/repo)")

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

    vulns, errors = parser_tool.parse_vulnerabilities(state.vuln_file_path)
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
            "audit_log": [AuditEntry(
                node="parse_vulnerabilities",
                action="NO_VULNERABILITIES_FOUND",
                detail="Vulnerability file is empty or all records were filtered",
            )],
        }

    logger.info("Parsed %d vulnerabilities", len(vulns))
    for v in vulns[:5]:
        logger.info("  %s", v.summary())

    return {
        "vulnerabilities": vulns,
        "parse_errors": errors,
        "audit_log": [AuditEntry(
            node="parse_vulnerabilities",
            action="VULNERABILITIES_PARSED",
            detail=f"count={len(vulns)}, parse_errors={len(errors)}",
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

    agent_config: AgentConfig = config["configurable"]["agent_config"]
    llm = agent_config.get_llm()

    repo_info = repo_inspector.inspect_repository(state.repo_path)
    analyzed = analyzer_tool.analyze_vulnerabilities(
        state.vulnerabilities, repo_info, llm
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
    agent_config: AgentConfig = config["configurable"]["agent_config"]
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
    agent_config: AgentConfig = config["configurable"]["agent_config"]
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
    agent_config: AgentConfig = config["configurable"]["agent_config"]
    repo_path = Path(state.repo_path)

    repo_info = repo_inspector.inspect_repository(state.repo_path)

    full_result = validator_tool.run_full_validation(
        repo_path=repo_path,
        original_vulns=state.vulnerabilities,
        has_test_script=repo_info.has_test_script and agent_config.run_tests,
        has_build_script=repo_info.has_build_script and agent_config.run_build,
        has_lint_script=repo_info.has_lint_script and agent_config.run_lint,
        run_snyk=agent_config.run_snyk_rescan,
        run_audit=agent_config.run_npm_audit,
        snyk_output_path=Path(state.vuln_file_path).parent / "rescan_result.json",
    )

    validation_model = ValidationResult(
        install_ok=any(s.name == "install" and s.passed for s in full_result.steps),
        tests_ok=any(s.name == "tests" and s.passed for s in full_result.steps),
        build_ok=any(s.name == "build" and s.passed for s in full_result.steps),
        lint_ok=any(s.name == "lint" and s.passed for s in full_result.steps),
        snyk_ok=any(s.name == "snyk_rescan" and s.passed for s in full_result.steps),
        npm_audit_ok=any(s.name == "audit" and s.passed for s in full_result.steps),
        vulns_before=full_result.vulns_before,
        vulns_after=full_result.vulns_after,
        new_vulns_introduced=full_result.new_vulns_introduced,
        output=full_result.summary,
    )

    logger.info("\nValidation results:\n%s", full_result.summary)

    return {
        "validation": validation_model,
        "validation_passed": full_result.passed,
        "audit_log": [AuditEntry(
            node="validate_fixes",
            action="VALIDATION_COMPLETE",
            detail=f"passed={full_result.passed}, new_vulns={full_result.new_vulns_introduced}",
            success=full_result.passed,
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
    agent_config: AgentConfig = config["configurable"]["agent_config"]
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
        commit_message = response.content.strip()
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


def node_push_and_create_pr(state: AgentState, config: RunnableConfig) -> dict:
    """Phase 8: Push the branch and create the GitHub PR."""
    agent_config: AgentConfig = config["configurable"]["agent_config"]
    llm = agent_config.get_llm()
    repo_path = Path(state.repo_path)

    # Push branch
    try:
        git_manager.push_branch(repo_path, state.fix_branch, state.remote_name)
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

    # Generate PR description with LLM
    from langchain_core.messages import HumanMessage

    validation_summary = state.validation.output if state.validation else ""
    risks = "\n".join(
        f"  - {item.package_name}: {item.notes}"
        for item in (state.remediation_plan.items if state.remediation_plan else [])
        if item.breaking_change_risk
    ) or "None identified"

    pr_description = None
    try:
        response = llm.invoke([
            HumanMessage(content=GENERATE_PR_DESCRIPTION_USER.format(
                repo_name=state.github_repo,
                base_branch=state.base_branch,
                fix_branch=state.fix_branch,
                plan_summary=state.remediation_plan.summary_table() if state.remediation_plan else "",
                vulns_before=state.validation.vulns_before if state.validation else 0,
                vulns_after=state.validation.vulns_after if state.validation else 0,
                vulns_fixed=max(0, (state.validation.vulns_before or 0) - (state.validation.vulns_after or 0)),
                vulns_remaining=state.validation.vulns_after if state.validation else 0,
                new_vulns=state.validation.new_vulns_introduced if state.validation else 0,
                validation_summary=validation_summary,
                risks=risks,
            ))
        ])
        pr_description = response.content.strip()
    except Exception as exc:
        logger.warning("LLM PR description generation failed: %s — using template", exc)

    # Create PR
    try:
        pr_url, pr_number = pr_manager.create_pull_request(
            github_repo=state.github_repo,
            fix_branch=state.fix_branch,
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
        f"  Fixed         : {max(0, (state.validation.vulns_before if state.validation else 0) - (state.validation.vulns_after if state.validation else 0))}",
        f"  Remaining     : {state.validation.vulns_after if state.validation else 'unknown'}",
        f"  New introduced: {state.validation.new_vulns_introduced if state.validation else 0}",
        "",
        "  Validation",
        "  " + "─" * 40,
        state.validation.output if state.validation else "  Not run",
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


def route_after_validate_inputs(state: AgentState) -> Literal["inspect_repository", END]:
    return END if state.error else "inspect_repository"


def route_after_inspect(state: AgentState) -> Literal["parse_vulnerabilities", END]:
    if state.error or not state.repo_valid:
        return END
    return "parse_vulnerabilities"


def route_after_parse(state: AgentState) -> Literal["analyze_vulnerabilities", END]:
    if state.error:
        return END
    if not state.vulnerabilities:
        return END  # No vulnerabilities = nothing to do, exit cleanly
    return "analyze_vulnerabilities"


def route_after_analyze(state: AgentState) -> Literal["plan_remediation", END]:
    return END if state.error else "plan_remediation"


def route_after_plan(state: AgentState) -> Literal["human_approval", END]:
    return END if state.error else "human_approval"


def route_after_approval(state: AgentState) -> Literal["setup_git_branch", END]:
    if state.error:
        return END
    if not state.remediation_plan or not state.remediation_plan.approved:
        return END
    return "setup_git_branch"


def route_after_git_setup(state: AgentState) -> Literal["apply_fixes", END]:
    return END if state.error else "apply_fixes"


def route_after_apply(state: AgentState) -> Literal["validate_fixes", END]:
    return END if state.error else "validate_fixes"


def route_after_validate(
    state: AgentState,
) -> Literal["commit_changes", "rollback"]:
    return "commit_changes" if state.validation_passed else "rollback"


def route_after_rollback(state: AgentState) -> Literal[END]:
    return END


def route_after_commit(state: AgentState) -> Literal["push_and_create_pr", END]:
    return END if state.error else "push_and_create_pr"


def route_after_pr(state: AgentState) -> Literal["final_report"]:
    return "final_report"


# ── Graph builder ─────────────────────────────────────────────────────────────


def build_graph(interrupt_for_approval: bool = True) -> StateGraph:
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
    builder.add_node("rollback", node_rollback)
    builder.add_node("commit_changes", node_commit_changes)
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
    builder.add_conditional_edges("rollback", route_after_rollback)
    builder.add_conditional_edges("commit_changes", route_after_commit)
    builder.add_conditional_edges("push_and_create_pr", route_after_pr)
    builder.add_edge("final_report", END)

    # Compile with memory checkpointer for state persistence + resumability
    checkpointer = MemorySaver()

    interrupt_nodes = ["human_approval"] if interrupt_for_approval else []

    return builder.compile(
        checkpointer=checkpointer,
        interrupt_before=interrupt_nodes,
    )
