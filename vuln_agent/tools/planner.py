"""
Remediation Planner — LLM-assisted grouping + deterministic deduplication.

Takes the list of analyzed vulnerabilities and produces a RemediationPlan:
  • Groups vulnerabilities that are resolved by the same package upgrade
  • Deduplicates overlapping fixes
  • Marks items requiring human approval
  • Produces the plan in priority order (critical → high → medium → low)
"""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from typing import Optional

from vuln_agent.models.vulnerability import (
    ConfidenceLevel,
    DependencyType,
    RemediationAction,
    RemediationPlan,
    RemediationPlanItem,
    Severity,
    Vulnerability,
)
from vuln_agent.prompts.templates import PLAN_REMEDIATION_SYSTEM, PLAN_REMEDIATION_USER

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.UNKNOWN: 4,
}


def _worst_severity(severities: list[Severity]) -> Severity:
    return min(severities, key=lambda s: _SEVERITY_ORDER[s], default=Severity.UNKNOWN)


# ── Deterministic grouping (before LLM) ──────────────────────────────────────


def _highest_version(versions: list[Optional[str]]) -> Optional[str]:
    """Return the highest valid semver string from a list, or None."""
    from packaging.version import Version, InvalidVersion
    best: Optional[str] = None
    for v in versions:
        if not v:
            continue
        try:
            if best is None or Version(v) > Version(best):
                best = v
        except InvalidVersion:
            pass
    return best


def _group_by_package_and_target(
    vulns: list[Vulnerability],
) -> dict[tuple[str, Optional[str]], list[Vulnerability]]:
    """
    Group vulnerabilities by package name, then consolidate to the HIGHEST
    target version across all vulnerabilities for that package.

    Rationale: when the same package has multiple vuln records pointing to
    different minimum-fix versions, only upgrading to the highest target
    actually resolves all of them.  Grouping by (package, lower_target) and
    (package, higher_target) separately would leave the lower-target group
    unresolved after the higher-target upgrade is applied.
    """
    # First pass: collect all vulns per package (for actionable items)
    by_package: dict[str, list[Vulnerability]] = defaultdict(list)
    non_actionable: dict[tuple[str, Optional[str]], list[Vulnerability]] = defaultdict(list)

    for vuln in vulns:
        if vuln.remediation_action in (
            RemediationAction.ALREADY_FIXED,
            RemediationAction.NO_FIX_AVAILABLE,
            RemediationAction.MANUAL_REVIEW,
        ):
            # Non-actionable items stay separate (keyed with None target)
            non_actionable[(vuln.package_name, None)].append(vuln)
        else:
            by_package[vuln.package_name].append(vuln)

    # Second pass: for each package pick the highest target version and
    # merge all vuln records under that single target key.
    groups: dict[tuple[str, Optional[str]], list[Vulnerability]] = defaultdict(list)

    for pkg_name, pkg_vulns in by_package.items():
        target_versions = [v.target_version for v in pkg_vulns]
        best_target = _highest_version(target_versions)
        # Rewrite every vuln's target_version to the highest so the executor
        # always installs the version that covers all known issues.
        for v in pkg_vulns:
            if v.target_version != best_target:
                logger.debug(
                    "Planner: raising %s target %s → %s to cover all vulns",
                    pkg_name, v.target_version, best_target,
                )
                v.target_version = best_target
        groups[(pkg_name, best_target)].extend(pkg_vulns)

    # Merge non-actionable items back in
    groups.update(non_actionable)

    return groups


def _build_plan_from_groups(
    groups: dict[tuple[str, Optional[str]], list[Vulnerability]],
) -> list[RemediationPlanItem]:
    """Convert grouped vulnerabilities into plan items."""
    items: list[RemediationPlanItem] = []

    for (pkg_name, target_version), group_vulns in groups.items():
        # Determine the consensus action for this group
        actions = [v.remediation_action for v in group_vulns if v.remediation_action]
        if not actions:
            action = RemediationAction.MANUAL_REVIEW
        else:
            # Prefer more specific actions over manual_review
            priority = [
                RemediationAction.UPGRADE_DIRECT,
                RemediationAction.NPM_OVERRIDE,
                RemediationAction.UPGRADE_TRANSITIVE,
                RemediationAction.REPLACE_PACKAGE,
                RemediationAction.MANUAL_REVIEW,
                RemediationAction.NO_FIX_AVAILABLE,
                RemediationAction.ALREADY_FIXED,
            ]
            action = min(actions, key=lambda a: priority.index(a) if a in priority else 99)

        confidences = [v.confidence for v in group_vulns if v.confidence]
        confidence_priority = [
            ConfidenceLevel.HIGH, ConfidenceLevel.MEDIUM,
            ConfidenceLevel.LOW, ConfidenceLevel.NONE
        ]
        # Use the lowest confidence in the group (most conservative)
        confidence = max(
            confidences,
            key=lambda c: confidence_priority.index(c) if c in confidence_priority else 99,
            default=ConfidenceLevel.NONE,
        )

        requires_approval = any(
            v.breaking_change_risk or
            v.remediation_action in (RemediationAction.REPLACE_PACKAGE,)
            for v in group_vulns
        )

        # Collect all notes
        notes_parts = list({v.manual_review_reason for v in group_vulns if v.manual_review_reason})
        notes = "; ".join(notes_parts) if notes_parts else None

        current_version = group_vulns[0].installed_version

        items.append(RemediationPlanItem(
            package_name=pkg_name,
            current_version=current_version,
            target_version=target_version,
            action=action,
            confidence=confidence,
            severity=_worst_severity([v.severity for v in group_vulns]),
            vulnerability_ids=[v.vuln_id for v in group_vulns],
            dependency_type=group_vulns[0].dependency_type,
            breaking_change_risk=any(v.breaking_change_risk for v in group_vulns),
            notes=notes,
            requires_human_approval=requires_approval,
        ))

    # Sort by severity then by action priority
    items.sort(key=lambda i: (_SEVERITY_ORDER[i.severity],))
    return items


# ── LLM-assisted grouping (optional refinement) ───────────────────────────────


def _llm_refine_plan(items: list[RemediationPlanItem], llm) -> list[RemediationPlanItem]:
    """
    Optional: ask the LLM to check for conflicts or interdependencies
    that the deterministic grouping might have missed.
    Returns items (potentially reordered or with updated notes).
    """
    from langchain_core.messages import HumanMessage, SystemMessage

    vulns_json = json.dumps(
        [item.model_dump() for item in items],
        indent=2,
        default=str,
    )
    user_msg = PLAN_REMEDIATION_USER.format(analyzed_vulns_json=vulns_json)

    try:
        response = llm.invoke([
            SystemMessage(content=PLAN_REMEDIATION_SYSTEM),
            HumanMessage(content=user_msg),
        ])
        content = response.content.strip()
        if content.startswith("```"):
            content = "\n".join(
                line for line in content.split("\n")
                if not line.startswith("```")
            )
        plan_data = json.loads(content)

        # The LLM may reorder or add notes; we only accept its grouping advice,
        # never its version strings (those were already validated by the analyzer).

        # Build a lookup keyed by (package_name, target_version) to handle
        # the case where the same package appears with different target versions.
        item_lookup: dict[tuple[str, Optional[str]], RemediationPlanItem] = {
            (i.package_name, i.target_version): i for i in items
        }
        refined_items: list[RemediationPlanItem] = []
        seen_keys: set[tuple[str, Optional[str]]] = set()

        for plan_item_data in plan_data.get("plan_items", []):
            pkg = plan_item_data.get("package_name")
            # Match on package_name; if multiple items share a name, preserve all.
            matched = [i for i in items if i.package_name == pkg]
            for matching in matched:
                key = (matching.package_name, matching.target_version)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                # Accept notes from LLM; ignore version changes
                if plan_item_data.get("notes"):
                    matching.notes = (matching.notes or "") + " | " + plan_item_data["notes"]
                refined_items.append(matching)
            # If LLM invented a package we don't know about, ignore it.

        # Add any items the LLM dropped (never remove items)
        for item in items:
            key = (item.package_name, item.target_version)
            if key not in seen_keys:
                refined_items.append(item)

        return refined_items

    except Exception as exc:
        logger.warning("LLM plan refinement failed (%s) — using deterministic plan", exc)
        return items


# ── Main planner ──────────────────────────────────────────────────────────────


def build_remediation_plan(
    analyzed_vulns: list[Vulnerability],
    llm,
    skip_llm_refinement: bool = False,
) -> RemediationPlan:
    """
    Build the complete remediation plan from analyzed vulnerabilities.

    Steps:
    1. Separate actionable from unresolvable
    2. Group by (package, target_version)
    3. Build plan items deterministically
    4. Optionally refine with LLM
    5. Count statistics
    """
    actionable = [
        v for v in analyzed_vulns
        if v.remediation_action != RemediationAction.ALREADY_FIXED
    ]
    already_fixed = [
        v for v in analyzed_vulns
        if v.remediation_action == RemediationAction.ALREADY_FIXED
    ]
    unresolved = [
        v for v in analyzed_vulns
        if v.remediation_action in (
            RemediationAction.NO_FIX_AVAILABLE,
            RemediationAction.MANUAL_REVIEW,
        )
    ]

    groups = _group_by_package_and_target(actionable)
    items = _build_plan_from_groups(groups)

    if not skip_llm_refinement and llm is not None:
        items = _llm_refine_plan(items, llm)

    auto_fixable = sum(
        1 for i in items
        if i.action not in (
            RemediationAction.MANUAL_REVIEW,
            RemediationAction.NO_FIX_AVAILABLE,
        )
        and not i.requires_human_approval
    )
    manual_required = sum(
        1 for i in items
        if i.requires_human_approval or i.action == RemediationAction.MANUAL_REVIEW
    )

    logger.info(
        "Plan: %d items | %d auto-fixable | %d manual | %d already-fixed | %d unresolved",
        len(items), auto_fixable, manual_required, len(already_fixed), len(unresolved),
    )

    return RemediationPlan(
        items=items,
        unresolved_vulnerabilities=unresolved,
        total_vulnerabilities=len(analyzed_vulns),
        auto_fixable=auto_fixable,
        manual_review_required=manual_required,
    )
