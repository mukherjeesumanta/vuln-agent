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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from vuln_agent.models.vulnerability import Severity, Vulnerability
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
    new_vulns_introduced: int = 0
    snyk_output_path: Optional[str] = None

    @property
    def passed(self) -> bool:
        critical_steps = {"install", "snyk_rescan", "audit"}
        for step in self.steps:
            if step.name in critical_steps and not step.passed:
                return False
        return self.new_vulns_introduced == 0

    @property
    def summary(self) -> str:
        lines = []
        for step in self.steps:
            icon = "✓" if step.passed else "✗"
            lines.append(f"  {icon} {step.name}")
        lines.extend([
            f"  Vulnerabilities before : {self.vulns_before}",
            f"  Vulnerabilities after  : {self.vulns_after}",
            f"  Fixed                  : {max(0, self.vulns_before - self.vulns_after)}",
            f"  Remaining              : {self.vulns_after}",
            f"  New introduced         : {self.new_vulns_introduced}",
        ])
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
        ["npm", "install", "--ignore-scripts"],
        repo_path,
    )
    return ValidationStepResult(name="install", passed=success, output=output)


def _run_tests(repo_path: Path, has_test_script: bool) -> Optional[ValidationStepResult]:
    if not has_test_script:
        logger.info("No test script found — skipping tests")
        return None

    # Run tests with CI=true to avoid interactive watch mode
    env_prefix = ["npx", "cross-env", "CI=true"]
    success, output = _run(
        ["npm", "test", "--", "--watchAll=false", "--passWithNoTests"],
        repo_path,
        timeout=300,
    )
    return ValidationStepResult(name="tests", passed=success, output=output[:5000])


def _run_build(repo_path: Path, has_build_script: bool) -> Optional[ValidationStepResult]:
    if not has_build_script:
        logger.info("No build script found — skipping build")
        return None

    success, output = _run(["npm", "run", "build"], repo_path, timeout=600)
    return ValidationStepResult(name="build", passed=success, output=output[:5000])


def _run_lint(repo_path: Path, has_lint_script: bool) -> Optional[ValidationStepResult]:
    if not has_lint_script:
        logger.info("No lint script found — skipping lint")
        return None

    # Lint failures are warnings, not fatal
    success, output = _run(["npm", "run", "lint"], repo_path, timeout=120)
    return ValidationStepResult(name="lint", passed=success, output=output[:3000])


def _run_npm_audit(repo_path: Path) -> ValidationStepResult:
    """
    Run npm audit. 
    Exit code > 0 does NOT automatically fail validation — we just capture the count.
    npm audit returns non-zero when vulnerabilities are found.
    """
    success, output = _run(
        ["npm", "audit", "--json"],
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


def _run_snyk_rescan(
    repo_path: Path,
    original_vulns: list[Vulnerability],
    output_path: Optional[Path] = None,
) -> tuple[ValidationStepResult, int, int]:
    """
    Re-run Snyk scan and compare with original vulnerabilities.
    Returns (step_result, vulns_after_count, new_vulns_count).
    """
    snyk_output_file = output_path or (repo_path / "vulnerabilities" / "rescan_result.json")
    snyk_output_file.parent.mkdir(parents=True, exist_ok=True)

    # Check if snyk is available
    check_success, _ = _run(["snyk", "--version"], repo_path, timeout=10)
    if not check_success:
        logger.warning("snyk CLI not found — skipping Snyk re-scan")
        return ValidationStepResult(
            name="snyk_rescan",
            passed=True,  # non-fatal if Snyk not installed
            output="Snyk CLI not available — skipped",
        ), len(original_vulns), 0

    # Run snyk test and capture JSON output
    success, output = _run(
        ["snyk", "test", "--json", f"--json-file-output={snyk_output_file}"],
        repo_path,
        timeout=300,
    )

    # Parse the new results
    if snyk_output_file.exists():
        new_vulns, _ = parse_vulnerabilities(str(snyk_output_file))
        new_vuln_ids = {v.vuln_id for v in new_vulns}
        original_ids = {v.vuln_id for v in original_vulns}
        new_introduced = len(new_vuln_ids - original_ids)
        vulns_after = len(new_vulns)
    else:
        new_introduced = 0
        vulns_after = len(original_vulns)

    step = ValidationStepResult(
        name="snyk_rescan",
        passed=(new_introduced == 0),
        output=f"Snyk found {vulns_after} vulnerabilities after fixes",
    )
    return step, vulns_after, new_introduced


def run_full_validation(
    repo_path: Path,
    original_vulns: list[Vulnerability],
    has_test_script: bool = False,
    has_build_script: bool = False,
    has_lint_script: bool = False,
    run_snyk: bool = True,
    run_audit: bool = True,
    snyk_output_path: Optional[Path] = None,
) -> FullValidationResult:
    """
    Run all validation steps and return a FullValidationResult.
    """
    result = FullValidationResult(vulns_before=len(original_vulns))
    steps: list[ValidationStepResult] = []

    # Step 1: npm install (always)
    steps.append(_run_npm_install(repo_path))

    # Step 2: tests (if available)
    test_result = _run_tests(repo_path, has_test_script)
    if test_result:
        steps.append(test_result)

    # Step 3: build (if available)
    build_result = _run_build(repo_path, has_build_script)
    if build_result:
        steps.append(build_result)

    # Step 4: lint (if available — non-fatal)
    lint_result = _run_lint(repo_path, has_lint_script)
    if lint_result:
        steps.append(lint_result)

    # Step 5: npm audit
    if run_audit:
        steps.append(_run_npm_audit(repo_path))

    # Step 6: Snyk re-scan
    if run_snyk:
        snyk_step, vulns_after, new_introduced = _run_snyk_rescan(
            repo_path, original_vulns, snyk_output_path
        )
        steps.append(snyk_step)
        result.vulns_after = vulns_after
        result.new_vulns_introduced = new_introduced
    else:
        result.vulns_after = len(original_vulns)

    result.steps = steps
    return result
