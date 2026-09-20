"""
Tests for the remediation executor (no npm or git required — mocked).
"""

import json
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from vuln_agent.models.vulnerability import (
    ConfidenceLevel,
    DependencyType,
    RemediationAction,
    RemediationPlanItem,
    Severity,
)
from vuln_agent.tools.executor import execute_remediation_plan


def make_item(
    pkg: str,
    current: str,
    target: str,
    action: RemediationAction = RemediationAction.UPGRADE_DIRECT,
    requires_approval: bool = False,
) -> RemediationPlanItem:
    return RemediationPlanItem(
        package_name=pkg,
        current_version=current,
        target_version=target,
        action=action,
        confidence=ConfidenceLevel.HIGH,
        severity=Severity.HIGH,
        vulnerability_ids=["TEST-1"],
        dependency_type=DependencyType.DIRECT,
        requires_human_approval=requires_approval,
    )


@pytest.fixture
def npm_project(tmp_path):
    pkg = {
        "name": "test-app",
        "version": "1.0.0",
        "dependencies": {
            "lodash": "^4.17.11",
            "axios": "^0.21.1",
        }
    }
    (tmp_path / "package.json").write_text(json.dumps(pkg, indent=2))
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 2}')
    return tmp_path


def test_direct_upgrade_edits_package_json(npm_project):
    """Verify package.json is updated when npm install succeeds."""
    item = make_item("lodash", "^4.17.11", "4.17.21")

    with patch("vuln_agent.tools.executor._run_npm", return_value=(True, "")):
        result = execute_remediation_plan(
            [item],
            npm_project,
            npm_project / "package.json",
        )

    assert result.all_successful
    pkg = json.loads((npm_project / "package.json").read_text())
    assert pkg["dependencies"]["lodash"] == "^4.17.21"


def test_package_json_rolled_back_on_npm_failure(npm_project):
    """If npm install fails, package.json must be restored."""
    item = make_item("lodash", "^4.17.11", "4.17.21")
    original_spec = "^4.17.11"

    with patch("vuln_agent.tools.executor._run_npm", return_value=(False, "npm error")):
        result = execute_remediation_plan(
            [item],
            npm_project,
            npm_project / "package.json",
        )

    assert not result.all_successful
    pkg = json.loads((npm_project / "package.json").read_text())
    # Must be rolled back to original
    assert pkg["dependencies"]["lodash"] == original_spec


def test_npm_override_added(npm_project):
    """npm_override action should add overrides block."""
    item = make_item("qs", "6.5.2", "6.10.3", action=RemediationAction.NPM_OVERRIDE)

    with patch("vuln_agent.tools.executor._run_npm", return_value=(True, "")):
        result = execute_remediation_plan(
            [item],
            npm_project,
            npm_project / "package.json",
        )

    assert result.all_successful
    pkg = json.loads((npm_project / "package.json").read_text())
    assert "overrides" in pkg
    assert pkg["overrides"]["qs"] == "6.10.3"


def test_human_approval_items_skipped(npm_project):
    """Items with requires_human_approval must not be applied."""
    item = make_item("crypto-old", "1.0.1", "2.0.0", requires_approval=True)

    with patch("vuln_agent.tools.executor._run_npm", return_value=(True, "")):
        result = execute_remediation_plan(
            [item],
            npm_project,
            npm_project / "package.json",
        )

    assert len(result.applied) == 0
    assert len(result.skipped) == 1
    pkg = json.loads((npm_project / "package.json").read_text())
    # package.json must be unchanged
    assert "crypto-old" not in pkg.get("dependencies", {})


def test_unknown_package_falls_back_to_override(npm_project):
    """
    Upgrading a package not in package.json (transitive dep) should
    automatically fall back to an npm override rather than failing.
    """
    item = make_item("nonexistent-package", "1.0.0", "2.0.0")

    with patch("vuln_agent.tools.executor._run_npm", return_value=(True, "")):
        result = execute_remediation_plan(
            [item],
            npm_project,
            npm_project / "package.json",
        )

    fix = result.applied[0]
    # The executor should fall back to npm_override and succeed
    assert fix.success is True
    assert fix.action == "npm_override"

    # The override must be written into package.json
    import json
    pkg = json.loads((npm_project / "package.json").read_text())
    assert pkg.get("overrides", {}).get("nonexistent-package") == "2.0.0"
