"""
Vulnerability Analyzer — LLM-assisted with deterministic pre-screening.

Architecture
────────────
1. Pre-screen (deterministic): skip obviously safe records
   (installed version already >= fixed version).
2. For each remaining vulnerability, call the LLM to determine:
   - appropriate action
   - target version
   - breaking-change risk
   - whether human approval is required
3. Post-process (deterministic): validate LLM output, reject hallucinated
   version strings, enforce safety rules.

The LLM is NEVER trusted to modify files or run commands.
It only produces structured JSON describing WHAT to do.
"""

from __future__ import annotations

import json
import logging
import os
import time
from typing import Optional

from packaging.version import Version, InvalidVersion

from vuln_agent.models.vulnerability import (
    ConfidenceLevel,
    DependencyType,
    RemediationAction,
    Vulnerability,
)
from vuln_agent.prompts.templates import (
    ANALYZE_VULNERABILITY_SYSTEM,
    ANALYZE_VULNERABILITY_USER,
)
from vuln_agent.tools.repo_inspector import RepoInfo

logger = logging.getLogger(__name__)


# ── Deterministic pre-screening ───────────────────────────────────────────────


def _is_already_fixed(vuln: Vulnerability) -> bool:
    """
    If the installed version is already >= the fixed version,
    the vulnerability is not actually present.
    This handles stale Snyk exports.
    """
    if not vuln.fixed_version or not vuln.installed_version:
        return False
    try:
        installed = Version(vuln.installed_version)
        fixed = Version(vuln.fixed_version)
        return installed >= fixed
    except InvalidVersion:
        return False


def _is_major_version_bump(current: str, target: str) -> bool:
    """Return True if the upgrade crosses a major version boundary."""
    try:
        return Version(current).major != Version(target).major
    except InvalidVersion:
        return False


def _validate_version_string(version: Optional[str]) -> bool:
    """Ensure the LLM didn't hallucinate a non-existent version format."""
    if version is None:
        return True
    try:
        Version(version)
        return True
    except InvalidVersion:
        return False


# ── LLM call wrapper ──────────────────────────────────────────────────────────


def _call_llm_for_analysis(
    vuln: Vulnerability,
    repo_info: RepoInfo,
    llm,
) -> dict:
    """
    Call the LLM to analyze a single vulnerability.
    Returns a parsed dict with action, target_version, etc.
    Falls back to MANUAL_REVIEW on any failure.
    """
    from langchain_core.messages import HumanMessage, SystemMessage

    direct_deps_str = json.dumps(repo_info.direct_dependencies, indent=2)
    dev_deps_str = json.dumps(repo_info.dev_dependencies, indent=2)
    overrides_str = json.dumps(repo_info.npm_overrides, indent=2)

    user_msg = ANALYZE_VULNERABILITY_USER.format(
        package_name=vuln.package_name,
        installed_version=vuln.installed_version,
        vulnerable_range=vuln.vulnerable_range or "unknown",
        fixed_version=vuln.fixed_version or "unknown",
        severity=vuln.severity.value,
        dependency_type=vuln.dependency_type.value,
        dependency_path=" > ".join(vuln.dependency_path) if vuln.dependency_path else "unknown",
        vuln_id=vuln.vuln_id,
        cve=vuln.cve or "N/A",
        title=vuln.title or "N/A",
        direct_deps=direct_deps_str,
        dev_deps=dev_deps_str,
        overrides=overrides_str,
    )

    try:
        response = llm.invoke([
            SystemMessage(content=ANALYZE_VULNERABILITY_SYSTEM),
            HumanMessage(content=user_msg),
        ])
        content = response.content.strip()

        # Strip markdown fences if the model included them despite instructions
        if content.startswith("```"):
            lines = content.split("\n")
            content = "\n".join(
                line for line in lines
                if not line.startswith("```")
            )

        return json.loads(content)

    except json.JSONDecodeError as exc:
        logger.warning("LLM returned invalid JSON for %s: %s", vuln.vuln_id, exc)
        return _manual_review_result("LLM returned invalid JSON")
    except Exception as exc:
        logger.warning("LLM call failed for %s: %s", vuln.vuln_id, exc)
        return _manual_review_result(f"LLM error: {exc}")


def _manual_review_result(reason: str) -> dict:
    return {
        "target_version": None,
        "action": RemediationAction.MANUAL_REVIEW.value,
        "confidence": ConfidenceLevel.NONE.value,
        "breaking_change_risk": False,
        "requires_human_approval": True,
        "notes": reason,
        "manual_review_reason": reason,
    }


# ── Post-processing: apply safety rules to LLM output ────────────────────────


def _apply_safety_rules(vuln: Vulnerability, llm_result: dict) -> dict:
    """
    Apply deterministic safety rules to the LLM's recommendation.
    The LLM's judgment is trusted for analysis but overridden for safety.
    """
    target = llm_result.get("target_version")
    current = vuln.installed_version

    # Rule 1: Validate version strings — never trust hallucinated versions
    if target and not _validate_version_string(target):
        logger.warning("LLM hallucinated invalid version '%s' for %s", target, vuln.package_name)
        llm_result["target_version"] = vuln.fixed_version  # fall back to Snyk's value
        llm_result["notes"] = (llm_result.get("notes", "") +
                               " [SAFETY: LLM version string rejected, using Snyk fixed_version]")

    # Rule 2: Major version bumps must always require human approval
    final_target = llm_result.get("target_version")
    if final_target and current != "unknown":
        if _is_major_version_bump(current, final_target):
            llm_result["breaking_change_risk"] = True
            llm_result["requires_human_approval"] = True
            llm_result["notes"] = (
                llm_result.get("notes", "") +
                f" [SAFETY: Major version bump {current} → {final_target} flagged for human review]"
            )

    # Rule 3: Package replacements always require human approval
    if llm_result.get("action") == RemediationAction.REPLACE_PACKAGE.value:
        llm_result["requires_human_approval"] = True

    # Rule 4: If no fix version at all, force manual_review
    if not llm_result.get("target_version") and llm_result.get("action") not in (
        RemediationAction.MANUAL_REVIEW.value,
        RemediationAction.NO_FIX_AVAILABLE.value,
        RemediationAction.ALREADY_FIXED.value,
    ):
        llm_result["action"] = RemediationAction.MANUAL_REVIEW.value
        llm_result["requires_human_approval"] = True
        llm_result["manual_review_reason"] = "No target version determined"

    return llm_result


# ── Main analyzer ─────────────────────────────────────────────────────────────


def analyze_vulnerabilities(
    vulnerabilities: list[Vulnerability],
    repo_info: RepoInfo,
    llm,
) -> list[Vulnerability]:
    """
    Analyze each vulnerability and enrich it with remediation decisions.

    Returns the same list with each Vulnerability's remediation fields populated.
    """
    analyzed: list[Vulnerability] = []

    for vuln in vulnerabilities:
        logger.info("Analyzing: %s", vuln.summary())

        # ── Deterministic pre-screening ───────────────────────────────────────
        if _is_already_fixed(vuln):
            logger.info("  → Already fixed (installed %s >= fixed %s)",
                        vuln.installed_version, vuln.fixed_version)
            vuln.remediation_action = RemediationAction.ALREADY_FIXED
            vuln.confidence = ConfidenceLevel.HIGH
            vuln.breaking_change_risk = False
            analyzed.append(vuln)
            continue

        if not vuln.fixed_version and not vuln.vulnerable_range:
            logger.info("  → No fix available in Snyk data")
            vuln.remediation_action = RemediationAction.NO_FIX_AVAILABLE
            vuln.confidence = ConfidenceLevel.NONE
            vuln.manual_review_reason = "No fixed version reported by Snyk"
            analyzed.append(vuln)
            continue

        # ── LLM analysis ──────────────────────────────────────────────────────
        llm_result = _call_llm_for_analysis(vuln, repo_info, llm)
        llm_result = _apply_safety_rules(vuln, llm_result)

        # Rate-limiting mitigation for free-tier endpoints like GitHub Models (limit: 15 RPM)
        if os.environ.get("OPENAI_API_BASE"):
            time.sleep(4.0)

        # ── Write results back onto the vulnerability object ──────────────────
        action_str = llm_result.get("action", RemediationAction.MANUAL_REVIEW.value)
        try:
            vuln.remediation_action = RemediationAction(action_str)
        except ValueError:
            vuln.remediation_action = RemediationAction.MANUAL_REVIEW

        confidence_str = llm_result.get("confidence", ConfidenceLevel.NONE.value)
        try:
            vuln.confidence = ConfidenceLevel(confidence_str)
        except ValueError:
            vuln.confidence = ConfidenceLevel.NONE

        vuln.target_version = llm_result.get("target_version")
        vuln.breaking_change_risk = bool(llm_result.get("breaking_change_risk", False))
        vuln.manual_review_reason = llm_result.get("manual_review_reason")

        logger.info(
            "  → action=%s  target=%s  confidence=%s  breaking=%s",
            vuln.remediation_action.value,
            vuln.target_version,
            vuln.confidence.value if vuln.confidence else None,
            vuln.breaking_change_risk,
        )

        analyzed.append(vuln)

    return analyzed
