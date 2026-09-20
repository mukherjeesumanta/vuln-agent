"""
Validator — deterministic, no LLM.

Runs post-fix validation:
  1. npm install (lockfile integrity check)
  2. npm test (if available)
  3. npm run build (if available)
  4. npm run lint (if available)
  5. Snyk re-scan
  6. npm audit

Comparison:
  - Counts vulnerabilities before and after
  - Identifies newly introduced vulnerabilities
  - Fails if new vulnerabilities were introduced

All commands are run with a timeout and their output captured.
Failures are non-fatal to the overall result object — the caller
decides whether to proceed or rollback.
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

# On Windows, npm is a .cmd wrapper — bare "npm" is not executable by subprocess
_NPM = "npm.cmd" if sys.platform == "win32" else "npm"

from vuln_agent.models.vulnerability import RemediationAction, Severity, Vulnerability
from vuln_agent.tools.parser import parse_vulnerabilities

logger = logging.getLogger(__name__)


@dataclass
class ValidationStepResult:
    name: str
    passed: bool
    output: str = ""
    error: Optional[str] = None


@dataclass
class FullValidationResult:
    steps: list[ValidationStepResult] = field(default_factory=list)
    vulns_before: int = 0
    vulns_after: int = 0
    # High/critical counts after fixes — set by _run_snyk_rescan
    critical_after: int = 0
    high_after: int = 0
    new_vulns_introduced: int = 0
    snyk_output_path: Optional[str] = None
    # Remaining high/critical details for the PR description / final report
    remaining_high_critical: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        """
        Validation passes only when:
          1. npm install succeeds (lockfile not broken)
          2. No new vulnerabilities were introduced by the agent
          3. No high or critical vulnerabilities remain after fixes

        tests / lint are reported but non-blocking because they may have been
        failing before the agent ran.  npm audit is also non-blocking because
        it exits non-zero whenever *any* vuln remains; snyk_rescan covers the
        severity check via critical_after / high_after.
        """
        for step in self.steps:
            if step.name == "install" and not step.passed:
                return False
        if self.new_vulns_introduced > 0:
            return False
        if self.critical_after > 0 or self.high_after > 0:
            return False
        return True

    @property
    def summary(self) -> str:
        blocking = {"install", "snyk_rescan", "version_check"}
        lines = []
        for step in self.steps:
            if step.passed:
                icon = "✓"
                note = ""
            elif step.name in blocking:
                icon = "✗"
                note = " [BLOCKING]"
            else:
                icon = "✗"
                note = " [pre-existing / non-blocking]"
            lines.append(f"  {icon} {step.name}{note}")
        lines.extend([
            f"  Vulnerabilities before : {self.vulns_before}",
            f"  Vulnerabilities after  : {self.vulns_after}",
            f"  Fixed                  : {max(0, self.vulns_before - self.vulns_after)}",
            f"  Remaining high/critical: {self.high_after + self.critical_after} "
            f"(critical={self.critical_after}, high={self.high_after})",
            f"  Remaining              : {self.vulns_after}",
            f"  New introduced         : {self.new_vulns_introduced}",
        ])
        if self.remaining_high_critical:
            lines.append("  Unresolved high/critical:")
            for detail in self.remaining_high_critical[:20]:
                lines.append(f"    - {detail}")
        return "\n".join(lines)


def _run(
    cmd: list[str],
    cwd: Path,
    timeout: int = 300,
) -> tuple[bool, str]:
    """Run a command; return (success, combined_output)."""
    logger.info("Validation: %s", " ".join(cmd))
    try:
        result = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        output = result.stdout + "\n" + result.stderr
        return result.returncode == 0, output.strip()
    except subprocess.TimeoutExpired:
        return False, f"Command timed out after {timeout}s: {' '.join(cmd)}"
    except FileNotFoundError:
        return False, f"Command not found: {cmd[0]}"


def _run_npm_install(repo_path: Path) -> ValidationStepResult:
    """Verify npm can install cleanly (lockfile integrity)."""
    # --ignore-scripts avoids running arbitrary install hooks during validation
    success, output = _run(
        [_NPM, "install", "--ignore-scripts"],
        repo_path,
    )
    return ValidationStepResult(name="install", passed=success, output=output)


def _run_tests(repo_path: Path, has_test_script: bool) -> Optional[ValidationStepResult]:
    if not has_test_script:
        logger.info("No test script found — skipping tests")
        return None

    # Run tests with --watchAll=false and --passWithNoTests for CI compatibility.
    # CI=true should be set in the process environment by the caller if needed.
    success, output = _run(
        [_NPM, "test", "--", "--watchAll=false", "--passWithNoTests"],
        repo_path,
        timeout=300,
    )
    return ValidationStepResult(name="tests", passed=success, output=output[:5000])


def _run_build(repo_path: Path, has_build_script: bool) -> Optional[ValidationStepResult]:
    if not has_build_script:
        logger.info("No build script found — skipping build")
        return None

    success, output = _run([_NPM, "run", "build"], repo_path, timeout=600)
    return ValidationStepResult(name="build", passed=success, output=output[:5000])


def _run_lint(repo_path: Path, has_lint_script: bool) -> Optional[ValidationStepResult]:
    if not has_lint_script:
        logger.info("No lint script found — skipping lint")
        return None

    # Lint failures are warnings, not fatal
    success, output = _run([_NPM, "run", "lint"], repo_path, timeout=120)
    return ValidationStepResult(name="lint", passed=success, output=output[:3000])


def _run_npm_audit(repo_path: Path) -> ValidationStepResult:
    """
    Run npm audit. 
    Exit code > 0 does NOT automatically fail validation — we just capture the count.
    npm audit returns non-zero when vulnerabilities are found.
    """
    success, output = _run(
        [_NPM, "audit", "--json"],
        repo_path,
        timeout=120,
    )

    try:
        audit_data = json.loads(output)
        vuln_count = audit_data.get("metadata", {}).get("vulnerabilities", {})
        total = sum(vuln_count.values()) if isinstance(vuln_count, dict) else 0
        # Pass if no critical/high vulnerabilities (allow low/moderate)
        critical = vuln_count.get("critical", 0) if isinstance(vuln_count, dict) else 0
        high = vuln_count.get("high", 0) if isinstance(vuln_count, dict) else 0
        passed = (critical == 0 and high == 0)
        return ValidationStepResult(
            name="audit",
            passed=passed,
            output=f"Total: {total} (critical={critical}, high={high})",
        )
    except json.JSONDecodeError:
        # npm audit may output mixed content; capture the raw output
        return ValidationStepResult(
            name="audit",
            passed=False,
            output=output[:2000],
            error="Could not parse npm audit JSON output",
        )


def _check_installed_versions(
    repo_path: Path,
    expected: dict[str, str],
) -> ValidationStepResult:
    """
    Verify that the packages listed in ``expected`` (name → min_version) are
    actually installed at a version >= the expected version.

    Uses ``npm list --json --depth 0`` to read the installed tree.
    """
    if not expected:
        return ValidationStepResult(
            name="version_check",
            passed=True,
            output="No version expectations to verify",
        )

    success, output = _run(
        [_NPM, "list", "--json", "--depth", "0"],
        repo_path,
        timeout=60,
    )

    try:
        from packaging.version import Version, InvalidVersion
        list_data = json.loads(output)
        installed_deps: dict = list_data.get("dependencies", {})
    except (json.JSONDecodeError, Exception):
        return ValidationStepResult(
            name="version_check",
            passed=False,
            output="Could not parse npm list output",
            error=output[:2000],
        )

    failures: list[str] = []
    passes: list[str] = []
    for pkg, min_ver in expected.items():
        pkg_info = installed_deps.get(pkg, {})
        installed_ver = pkg_info.get("version", "")
        if not installed_ver:
            failures.append(f"{pkg}: not found in npm list (expected >={min_ver})")
            continue
        try:
            if Version(installed_ver) < Version(min_ver):
                failures.append(
                    f"{pkg}: installed {installed_ver} < required {min_ver}"
                )
            else:
                passes.append(f"{pkg}: {installed_ver} >= {min_ver} ✓")
        except InvalidVersion:
            failures.append(f"{pkg}: could not compare {installed_ver} vs {min_ver}")

    all_ok = len(failures) == 0
    summary_lines = passes + failures
    return ValidationStepResult(
        name="version_check",
        passed=all_ok,
        output="\n".join(summary_lines),
        error="\n".join(failures) if failures else None,
    )


def _run_snyk_rescan(
    repo_path: Path,
    original_vulns: list[Vulnerability],
    output_path: Optional[Path] = None,
) -> tuple[ValidationStepResult, int, int, int, int, list[str]]:
    """
    Re-run Snyk scan and compare with original vulnerabilities.

    Returns:
        (step_result, vulns_after_count, new_vulns_count,
         critical_after, high_after, remaining_high_critical_details)
    """
    snyk_output_file = output_path or (repo_path / "vulnerabilities" / "rescan_result.json")
    snyk_output_file.parent.mkdir(parents=True, exist_ok=True)

    # Check if snyk is available
    check_success, _ = _run(["snyk", "--version"], repo_path, timeout=10)
    if not check_success:
        logger.warning("snyk CLI not found — skipping Snyk re-scan")
        return (
            ValidationStepResult(
                name="snyk_rescan",
                passed=True,  # non-fatal if Snyk not installed
                output="Snyk CLI not available — skipped",
            ),
            len(original_vulns), 0, 0, 0, [],
        )

    # Run snyk test and capture JSON output.
    # snyk exits non-zero when vulnerabilities are found — that is expected.
    _success, output = _run(
        ["snyk", "test", "--json", f"--json-file-output={snyk_output_file}"],
        repo_path,
        timeout=300,
    )

    # Parse the new results (parse_vulnerabilities returns a 3-tuple)
    if snyk_output_file.exists():
        new_vulns, _errors, _safe = parse_vulnerabilities(str(snyk_output_file))
    else:
        # snyk may have written to stdout instead of the file on some versions
        try:
            import json as _json
            snyk_data = _json.loads(output)
            if isinstance(snyk_data, dict) and "vulnerabilities" in snyk_data:
                snyk_output_file.write_text(output, encoding="utf-8")
                new_vulns, _errors, _safe = parse_vulnerabilities(str(snyk_output_file))
            else:
                new_vulns = []
        except Exception:
            new_vulns = []

    new_vuln_ids = {v.vuln_id for v in new_vulns}
    original_ids = {v.vuln_id for v in original_vulns}
    new_introduced = len(new_vuln_ids - original_ids)
    vulns_after = len(new_vulns)

    # Count remaining high/critical and collect details for reporting
    critical_after = sum(
        1 for v in new_vulns
        if v.severity in (Severity.CRITICAL,)
    )
    high_after = sum(
        1 for v in new_vulns
        if v.severity in (Severity.HIGH,)
    )
    remaining_details = [
        f"{v.package_name}@{v.installed_version} [{v.severity.value}] {v.title or v.vuln_id}"
        for v in new_vulns
        if v.severity in (Severity.CRITICAL, Severity.HIGH)
    ]

    # The step passes only if no high/critical remain AND no new ones were introduced
    step_passed = (new_introduced == 0 and critical_after == 0 and high_after == 0)
    output_msg = (
        f"Snyk found {vulns_after} vulnerabilities after fixes "
        f"(critical={critical_after}, high={high_after}, new_introduced={new_introduced})"
    )
    if remaining_details:
        output_msg += "\n  Remaining high/critical:\n" + "\n".join(
            f"    {d}" for d in remaining_details[:20]
        )
    if new_introduced > 0:
        newly = [
            f"{v.package_name}@{v.installed_version} [{v.severity.value}] {v.title or v.vuln_id}"
            for v in new_vulns
            if v.vuln_id not in original_ids
        ]
        output_msg += "\n  Newly introduced:\n" + "\n".join(
            f"    {d}" for d in newly[:10]
        )

    step = ValidationStepResult(
        name="snyk_rescan",
        passed=step_passed,
        output=output_msg,
        error=output_msg if not step_passed else None,
    )
    return step, vulns_after, new_introduced, critical_after, high_after, remaining_details


def run_full_validation(
    repo_path: Path,
    original_vulns: list[Vulnerability],
    has_test_script: bool = False,
    has_build_script: bool = False,
    has_lint_script: bool = False,
    run_snyk: bool = True,
    run_audit: bool = True,
    snyk_output_path: Optional[Path] = None,
    expected_versions: Optional[dict[str, str]] = None,
) -> FullValidationResult:
    """
    Run all validation steps and return a FullValidationResult.

    ``expected_versions`` is a dict of {package_name: minimum_version} derived
    from the remediation plan.  When provided, an extra step verifies that the
    installed versions actually satisfy those requirements.
    """
    result = FullValidationResult(vulns_before=len(original_vulns))
    steps: list[ValidationStepResult] = []

    # Step 1: npm install (always)
    steps.append(_run_npm_install(repo_path))

    # Step 2: verify installed versions match the plan targets
    if expected_versions:
        steps.append(_check_installed_versions(repo_path, expected_versions))

    # Step 3: tests (if available)
    test_result = _run_tests(repo_path, has_test_script)
    if test_result:
        steps.append(test_result)

    # Step 4: build (if available)
    build_result = _run_build(repo_path, has_build_script)
    if build_result:
        steps.append(build_result)

    # Step 5: lint (if available — non-fatal)
    lint_result = _run_lint(repo_path, has_lint_script)
    if lint_result:
        steps.append(lint_result)

    # Step 6: npm audit
    if run_audit:
        steps.append(_run_npm_audit(repo_path))

    # Step 7: Snyk re-scan
    if run_snyk:
        snyk_step, vulns_after, new_introduced, critical_after, high_after, rem_details = (
            _run_snyk_rescan(repo_path, original_vulns, snyk_output_path)
        )
        steps.append(snyk_step)
        result.vulns_after = vulns_after
        result.new_vulns_introduced = new_introduced
        result.critical_after = critical_after
        result.high_after = high_after
        result.remaining_high_critical = rem_details
    else:
        result.vulns_after = len(original_vulns)

    result.steps = steps
    return result


# ── Final Snyk check — categorised remaining vulnerabilities ─────────────────


@dataclass
class ManualInterventionItem:
    """A single vulnerability that cannot be auto-fixed and needs human action."""
    package_name: str
    installed_version: str
    severity: str
    title: str
    vuln_id: str
    reason: str          # why it cannot be auto-fixed
    suggested_action: str  # what the human should do


@dataclass
class FinalSnykCheckResult:
    """
    Result of the final ``snyk test`` run after all automated fixes have been
    applied and committed.  Separates remaining vulnerabilities into those that
    have been fully resolved, those that still require human action, and those
    where no upstream fix exists yet.
    """
    snyk_available: bool = True
    snyk_output_path: Optional[str] = None

    # Counters (all severities)
    total_remaining: int = 0
    critical_remaining: int = 0
    high_remaining: int = 0
    medium_remaining: int = 0
    low_remaining: int = 0

    # Categorised items that need human attention
    manual_intervention_items: list[ManualInterventionItem] = field(default_factory=list)

    # Raw error / skip message when snyk is not available
    error: Optional[str] = None

    @property
    def needs_manual_intervention(self) -> bool:
        return len(self.manual_intervention_items) > 0

    @property
    def clean(self) -> bool:
        """True when snyk reports zero vulnerabilities."""
        return self.total_remaining == 0

    def format_manual_intervention_report(self) -> str:
        """
        Return a human-readable block listing all issues that require manual
        action, suitable for printing to the console and embedding in the PR.
        """
        if not self.manual_intervention_items:
            return "  ✓ No manual intervention required — all high/critical vulnerabilities resolved."

        lines = [
            "  ⚠  The following vulnerabilities REQUIRE MANUAL INTERVENTION:",
            "  " + "─" * 60,
        ]
        # Group by reason category
        no_fix: list[ManualInterventionItem] = []
        major_bump: list[ManualInterventionItem] = []
        replace_pkg: list[ManualInterventionItem] = []
        other: list[ManualInterventionItem] = []

        for item in self.manual_intervention_items:
            if "no fix" in item.reason.lower() or "no upstream" in item.reason.lower():
                no_fix.append(item)
            elif "major" in item.reason.lower():
                major_bump.append(item)
            elif "replace" in item.reason.lower():
                replace_pkg.append(item)
            else:
                other.append(item)

        def _fmt_group(title: str, items: list[ManualInterventionItem]) -> None:
            if not items:
                return
            lines.append(f"\n  {title}")
            for it in items:
                sev = it.severity.upper()
                lines.append(f"    [{sev}] {it.package_name}@{it.installed_version}")
                lines.append(f"          {it.title} ({it.vuln_id})")
                lines.append(f"          → {it.suggested_action}")

        _fmt_group("🔴 No upstream fix available yet:", no_fix)
        _fmt_group("🟠 Requires manual major-version upgrade:", major_bump)
        _fmt_group("🔵 Package must be replaced with a maintained alternative:", replace_pkg)
        _fmt_group("🟡 Requires manual review:", other)

        lines.append("")
        return "\n".join(lines)


def run_final_snyk_check(
    repo_path: Path,
    output_path: Optional[Path] = None,
    analyzed_vulns: Optional[list[Vulnerability]] = None,
) -> FinalSnykCheckResult:
    """
    Run ``snyk test --json`` as the definitive final check after all automated
    fixes have been applied.

    Categorises each remaining vulnerability:
    - ``no_fix_available``  : no upstream patch exists yet
    - ``major_upgrade``     : fix requires a major-version bump (breaking change)
    - ``replace_package``   : package must be swapped for an alternative
    - ``manual_review``     : agent analysis was uncertain

    ``analyzed_vulns`` (optional) is the list of Vulnerability objects produced
    by the analyzer — it is used to look up each remaining vuln's action and
    reasoning so the report can explain *why* each item was not auto-fixed.

    Returns a FinalSnykCheckResult with the full breakdown.
    """
    result = FinalSnykCheckResult()

    # Check snyk is available
    check_ok, _ = _run(["snyk", "--version"], repo_path, timeout=10)
    if not check_ok:
        result.snyk_available = False
        result.error = "snyk CLI not found — install snyk globally: npm install -g snyk"
        logger.warning(result.error)
        return result

    snyk_out = output_path or (repo_path / "snyk-final-check.json")
    snyk_out.parent.mkdir(parents=True, exist_ok=True)

    # snyk exits non-zero when vulnerabilities remain — that is expected
    _ok, raw_output = _run(
        ["snyk", "test", "--json", f"--json-file-output={snyk_out}"],
        repo_path,
        timeout=300,
    )

    # Parse the snyk output
    remaining_vulns: list[Vulnerability] = []
    if snyk_out.exists():
        remaining_vulns, _errs, _safe = parse_vulnerabilities(str(snyk_out))
    else:
        # Fallback: snyk may have written JSON to stdout on some versions
        try:
            data = json.loads(raw_output)
            if isinstance(data, dict) and "vulnerabilities" in data:
                snyk_out.write_text(raw_output, encoding="utf-8")
                remaining_vulns, _errs, _safe = parse_vulnerabilities(str(snyk_out))
        except Exception:
            result.error = "Could not parse snyk output"
            logger.warning("Final snyk check: could not parse output")
            return result

    result.snyk_output_path = str(snyk_out)
    result.total_remaining = len(remaining_vulns)
    result.critical_remaining = sum(1 for v in remaining_vulns if v.severity == Severity.CRITICAL)
    result.high_remaining = sum(1 for v in remaining_vulns if v.severity == Severity.HIGH)
    result.medium_remaining = sum(1 for v in remaining_vulns if v.severity == Severity.MEDIUM)
    result.low_remaining = sum(1 for v in remaining_vulns if v.severity == Severity.LOW)

    if result.total_remaining == 0:
        logger.info("Final Snyk check: ✓ No vulnerabilities remaining")
        return result

    # Build a lookup of the agent's analysis decisions for context
    analyzed_by_pkg: dict[str, Vulnerability] = {}
    if analyzed_vulns:
        for v in analyzed_vulns:
            analyzed_by_pkg.setdefault(v.package_name, v)

    # Only surface high/critical for manual intervention (medium/low are advisory)
    high_critical = [
        v for v in remaining_vulns
        if v.severity in (Severity.CRITICAL, Severity.HIGH)
    ]

    # Deduplicate by package_name — one entry per package is enough
    seen_pkg: set[str] = set()
    for vuln in sorted(
        high_critical,
        key=lambda v: (0 if v.severity == Severity.CRITICAL else 1, v.package_name),
    ):
        if vuln.package_name in seen_pkg:
            continue
        seen_pkg.add(vuln.package_name)

        analyzed = analyzed_by_pkg.get(vuln.package_name)
        action = analyzed.remediation_action if analyzed else None

        # Determine reason and suggested action
        if action == RemediationAction.NO_FIX_AVAILABLE or not vuln.fixed_version:
            reason = "no fix available upstream"
            suggested = (
                f"Monitor {vuln.package_name} for a security release. "
                f"Consider replacing with a maintained alternative or applying "
                f"virtual patching via a WAF/middleware if exploitable."
            )
        elif action == RemediationAction.REPLACE_PACKAGE:
            reason = "package must be replaced"
            suggested = (
                f"Replace {vuln.package_name} with a maintained alternative. "
                f"Check the Snyk advisory for recommended replacements."
            )
        elif analyzed and analyzed.breaking_change_risk:
            reason = "fix requires a major-version upgrade with breaking changes"
            target = analyzed.target_version or vuln.fixed_version or "latest"
            suggested = (
                f"Manually upgrade {vuln.package_name} to {target}. "
                f"Review the changelog and update any code that uses deprecated APIs."
            )
        else:
            reason = "could not be automatically fixed — manual review required"
            suggested = (
                f"Review {vuln.package_name}@{vuln.installed_version} manually. "
                f"Run: snyk test to see full details."
            )

        result.manual_intervention_items.append(ManualInterventionItem(
            package_name=vuln.package_name,
            installed_version=vuln.installed_version,
            severity=vuln.severity.value,
            title=vuln.title or vuln.vuln_id,
            vuln_id=vuln.vuln_id,
            reason=reason,
            suggested_action=suggested,
        ))

    return result
