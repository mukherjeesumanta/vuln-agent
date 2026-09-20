"""
Remediation Executor — deterministic, no LLM.

Applies the approved remediation plan to the repository.

Decision matrix for HOW to apply each fix:
┌─────────────────────────┬──────────────────────────────────────────────────┐
│ Action                  │ What the executor does                           │
├─────────────────────────┼──────────────────────────────────────────────────┤
│ upgrade_direct          │ Edit package.json version range, run npm install │
│ npm_override            │ Add/update "overrides" block in package.json,    │
│                         │ run npm install                                  │
│ upgrade_transitive      │ Identify parent package, upgrade it (recursive)  │
│ replace_package         │ ← ALWAYS requires_human_approval; skipped here   │
│ manual_review           │ Skipped — logged for human                       │
│ no_fix_available        │ Skipped — logged for human                       │
│ already_fixed           │ No-op                                            │
└─────────────────────────┴──────────────────────────────────────────────────┘

Key safety rules:
  - Never edits files outside the repository
  - Never installs packages not listed in the plan
  - Records every change in an AppliedFix log
  - If npm install fails, reverts the package.json change
"""

from __future__ import annotations

import copy
import json
import logging
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# On Windows, npm is a .cmd wrapper — bare "npm" is not executable by subprocess
_NPM = "npm.cmd" if sys.platform == "win32" else "npm"

from vuln_agent.models.vulnerability import RemediationAction, RemediationPlanItem

logger = logging.getLogger(__name__)


@dataclass
class AppliedFix:
    """Record of a single change made by the executor."""
    package_name: str
    action: str
    old_version: Optional[str]
    new_version: Optional[str]
    file_changed: str
    vulnerability_ids: list[str]
    success: bool
    error: Optional[str] = None


@dataclass
class ExecutionResult:
    applied: list[AppliedFix] = field(default_factory=list)
    skipped: list[RemediationPlanItem] = field(default_factory=list)
    changed_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def all_successful(self) -> bool:
        return all(f.success for f in self.applied) and not self.errors


def _run_npm(
    args: list[str],
    cwd: Path,
    timeout: int = 300,
) -> tuple[bool, str]:
    """Run an npm command. Returns (success, output)."""
    cmd = [_NPM] + args
    logger.info("Running: %s", " ".join(cmd))
    try:
        result = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = result.stdout + result.stderr
        if result.returncode != 0:
            logger.warning("npm command failed:\n%s", output)
            return False, output
        return True, output
    except subprocess.TimeoutExpired:
        return False, f"npm command timed out after {timeout}s"
    except FileNotFoundError:
        return False, "npm not found. Ensure Node.js is installed."


def _read_package_json(pkg_path: Path) -> dict:
    return json.loads(pkg_path.read_text(encoding="utf-8"))


def _write_package_json(pkg_path: Path, data: dict) -> None:
    pkg_path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _resolve_dep_section(
    package_json: dict,
    package_name: str,
) -> Optional[str]:
    """
    Return which section (dependencies/devDependencies/peerDependencies)
    the package appears in, or None if not found.
    """
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        if package_name in package_json.get(section, {}):
            return section
    return None


# ── Fix strategies ────────────────────────────────────────────────────────────


def _apply_direct_upgrade(
    item: RemediationPlanItem,
    pkg_path: Path,
    repo_root: Path,
) -> AppliedFix:
    """
    Edit the version range in package.json then run npm install.
    Preserves the existing range prefix (^ or ~) where safe.
    """
    package_json = _read_package_json(pkg_path)
    section = _resolve_dep_section(package_json, item.package_name)

    if section is None:
        return AppliedFix(
            package_name=item.package_name,
            action=item.action.value,
            old_version=item.current_version,
            new_version=item.target_version,
            file_changed=str(pkg_path.relative_to(repo_root)),
            vulnerability_ids=item.vulnerability_ids,
            success=False,
            error=f"Package '{item.package_name}' not found in package.json "
                  f"(checked dependencies, devDependencies, peerDependencies). "
                  f"It may be a transitive dependency — consider npm_override instead.",
        )

    old_spec = package_json[section][item.package_name]

    # Preserve the existing prefix (^, ~, or none) unless it's an exact pin
    prefix = ""
    if old_spec and old_spec[0] in ("^", "~"):
        prefix = old_spec[0]

    new_spec = f"{prefix}{item.target_version}"
    backup_json = copy.deepcopy(package_json)  # deep copy — nested dicts (overrides, etc.) must be independent

    # Write new version
    package_json[section][item.package_name] = new_spec
    _write_package_json(pkg_path, package_json)
    logger.info("Updated %s: %s → %s in %s", item.package_name, old_spec, new_spec, section)

    # Run npm install to update the lockfile
    success, output = _run_npm(["install"], repo_root)

    if not success:
        # Rollback the package.json change (backup_json is a deep copy — safe to write as-is)
        logger.warning("npm install failed — reverting package.json for %s", item.package_name)
        _write_package_json(pkg_path, backup_json)
        return AppliedFix(
            package_name=item.package_name,
            action=item.action.value,
            old_version=old_spec,
            new_version=new_spec,
            file_changed=str(pkg_path.relative_to(repo_root)),
            vulnerability_ids=item.vulnerability_ids,
            success=False,
            error=f"npm install failed after updating {item.package_name}. Output:\n{output[:2000]}",
        )

    return AppliedFix(
        package_name=item.package_name,
        action=item.action.value,
        old_version=old_spec,
        new_version=new_spec,
        file_changed=str(pkg_path.relative_to(repo_root)),
        vulnerability_ids=item.vulnerability_ids,
        success=True,
    )


def _apply_npm_override(
    item: RemediationPlanItem,
    pkg_path: Path,
    repo_root: Path,
) -> AppliedFix:
    """
    Add or update an entry in package.json "overrides" block.
    npm overrides (npm 8.3+) force a specific version of a transitive dep.

    Note: "overrides" is npm's native mechanism.
    Yarn uses "resolutions" — we write both for compatibility.
    """
    package_json = _read_package_json(pkg_path)
    backup_json = copy.deepcopy(package_json)  # snapshot before any mutation

    overrides = package_json.setdefault("overrides", {})
    old_override = overrides.get(item.package_name)

    overrides[item.package_name] = item.target_version

    # Also write "resolutions" for Yarn compatibility
    resolutions = package_json.get("resolutions", {})
    if resolutions:
        resolutions[item.package_name] = item.target_version

    _write_package_json(pkg_path, package_json)
    logger.info(
        "Set override: %s → %s (was: %s)",
        item.package_name, item.target_version, old_override or "not set",
    )

    success, output = _run_npm(["install"], repo_root)

    if not success:
        # Rollback — restore the full pre-mutation snapshot (covers overrides + resolutions)
        _write_package_json(pkg_path, backup_json)
        return AppliedFix(
            package_name=item.package_name,
            action=item.action.value,
            old_version=old_override,
            new_version=item.target_version,
            file_changed=str(pkg_path.relative_to(repo_root)),
            vulnerability_ids=item.vulnerability_ids,
            success=False,
            error=f"npm install failed after adding override. Output:\n{output[:2000]}",
        )

    return AppliedFix(
        package_name=item.package_name,
        action=item.action.value,
        old_version=old_override,
        new_version=item.target_version,
        file_changed=str(pkg_path.relative_to(repo_root)),
        vulnerability_ids=item.vulnerability_ids,
        success=True,
    )


# ── Second-pass: override residual high/critical packages ────────────────────


def apply_npm_overrides_for_packages(
    packages: dict[str, str],
    pkg_path: Path,
    repo_root: Path,
) -> "ExecutionResult":
    """
    Bulk-apply npm overrides for a set of {package_name: target_version} pairs.

    Used as a second-pass after the first validation still finds high/critical
    vulnerabilities.  Writes all overrides in a single package.json edit and
    then runs npm install once.

    Returns an ExecutionResult describing what was changed.
    """
    result = ExecutionResult()
    if not packages:
        return result

    package_json = _read_package_json(pkg_path)
    backup_json = copy.deepcopy(package_json)
    overrides = package_json.setdefault("overrides", {})
    changed: list[tuple[str, str, str]] = []  # (name, old, new)

    for pkg_name, target_ver in packages.items():
        old = overrides.get(pkg_name, "<not set>")
        overrides[pkg_name] = target_ver
        changed.append((pkg_name, old, target_ver))
        logger.info("Second-pass override: %s → %s (was: %s)", pkg_name, target_ver, old)

    # Also update "resolutions" for Yarn compatibility if present
    resolutions = package_json.get("resolutions", {})
    if resolutions:
        for pkg_name, target_ver in packages.items():
            resolutions[pkg_name] = target_ver

    _write_package_json(pkg_path, package_json)
    success, output = _run_npm(["install"], repo_root)

    if not success:
        logger.warning("Second-pass npm install failed — reverting overrides")
        _write_package_json(pkg_path, backup_json)
        for pkg_name, old_ver, new_ver in changed:
            fix = AppliedFix(
                package_name=pkg_name,
                action=RemediationAction.NPM_OVERRIDE.value,
                old_version=old_ver,
                new_version=new_ver,
                file_changed=str(pkg_path.relative_to(repo_root)),
                vulnerability_ids=[],
                success=False,
                error=f"Second-pass npm install failed:\n{output[:2000]}",
            )
            result.applied.append(fix)
            result.errors.append(f"Second-pass override failed for {pkg_name}")
        return result

    for pkg_name, old_ver, new_ver in changed:
        fix = AppliedFix(
            package_name=pkg_name,
            action=RemediationAction.NPM_OVERRIDE.value,
            old_version=old_ver,
            new_version=new_ver,
            file_changed=str(pkg_path.relative_to(repo_root)),
            vulnerability_ids=[],
            success=True,
        )
        result.applied.append(fix)

    result.changed_files = [
        str(pkg_path.relative_to(repo_root)),
        *([str(repo_root / "package-lock.json")]
          if (repo_root / "package-lock.json").exists() else []),
    ]
    return result


# ── Main executor ─────────────────────────────────────────────────────────────


def execute_remediation_plan(
    plan_items: list[RemediationPlanItem],
    repo_root: Path,
    package_json_path: Path,
) -> ExecutionResult:
    """
    Apply all approved, automatable plan items.
    Items requiring human approval are skipped and logged.
    """
    result = ExecutionResult()
    changed_files_set: set[str] = set()

    for item in plan_items:
        logger.info("Applying: %s", item.description)

        # ── Skip items that should not be automated ───────────────────────────
        if item.requires_human_approval:
            logger.info("  → SKIPPED (requires human approval)")
            result.skipped.append(item)
            continue

        if item.action in (
            RemediationAction.MANUAL_REVIEW,
            RemediationAction.NO_FIX_AVAILABLE,
            RemediationAction.ALREADY_FIXED,
            RemediationAction.REPLACE_PACKAGE,  # always requires human action
        ):
            logger.info("  → SKIPPED (%s)", item.action.value)
            result.skipped.append(item)
            continue

        if item.target_version is None:
            logger.warning("  → SKIPPED (no target version)")
            result.skipped.append(item)
            continue

        # ── Apply the fix ─────────────────────────────────────────────────────
        try:
            if item.action == RemediationAction.UPGRADE_DIRECT:
                fix = _apply_direct_upgrade(item, package_json_path, repo_root)
                # Auto-fallback: if the package is not in package.json (it's a
                # transitive dep), try an npm override before giving up.
                if not fix.success and "not found in package.json" in (fix.error or ""):
                    logger.info(
                        "  → Direct upgrade failed (transitive dep) — falling back to npm override for %s",
                        item.package_name,
                    )
                    fix = _apply_npm_override(item, package_json_path, repo_root)
                    if fix.success:
                        fix.action = RemediationAction.NPM_OVERRIDE.value

            elif item.action == RemediationAction.NPM_OVERRIDE:
                fix = _apply_npm_override(item, package_json_path, repo_root)

            elif item.action == RemediationAction.UPGRADE_TRANSITIVE:
                # Transitive upgrades: try npm override first (safest approach)
                # The LLM already decided this — we trust it but use override as mechanism
                logger.info(
                    "  → Treating upgrade_transitive as npm_override for %s",
                    item.package_name,
                )
                fix = _apply_npm_override(item, package_json_path, repo_root)

            else:
                logger.warning("  → Unknown action: %s", item.action.value)
                result.skipped.append(item)
                continue

        except Exception as exc:
            logger.error("Unexpected error applying fix for %s: %s", item.package_name, exc)
            fix = AppliedFix(
                package_name=item.package_name,
                action=item.action.value,
                old_version=item.current_version,
                new_version=item.target_version,
                file_changed=str(package_json_path.relative_to(repo_root)),
                vulnerability_ids=item.vulnerability_ids,
                success=False,
                error=str(exc),
            )

        result.applied.append(fix)

        if fix.success:
            changed_files_set.add(str(package_json_path.relative_to(repo_root)))
            lock_path = repo_root / "package-lock.json"
            if lock_path.exists():
                changed_files_set.add("package-lock.json")
            logger.info("  ✓ Applied: %s → %s", fix.old_version, fix.new_version)
        else:
            result.errors.append(
                f"Failed to fix {item.package_name}: {fix.error}"
            )
            logger.error("  ✗ Failed: %s", fix.error)

    result.changed_files = sorted(changed_files_set)
    return result
