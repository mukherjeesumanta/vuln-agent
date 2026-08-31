"""
Tests for the repository inspector.
"""

import json
import subprocess
from pathlib import Path

import pytest

from vuln_agent.tools.repo_inspector import inspect_repository, repo_info_summary


@pytest.fixture
def fake_npm_repo(tmp_path):
    """Create a minimal npm project for testing."""
    pkg = {
        "name": "test-app",
        "version": "1.0.0",
        "scripts": {"test": "jest", "build": "react-scripts build", "lint": "eslint src/"},
        "dependencies": {
            "react": "^18.2.0",
            "axios": "^0.21.1",
            "lodash": "^4.17.11",
        },
        "devDependencies": {
            "jest": "^29.0.0",
        },
    }
    (tmp_path / "package.json").write_text(json.dumps(pkg))
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 2}')

    # Init git repo
    subprocess.run(["git", "init"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@test.com"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, capture_output=True)

    return tmp_path


def test_valid_npm_repo(fake_npm_repo):
    info = inspect_repository(str(fake_npm_repo))
    assert info.is_npm is True
    assert info.is_git is True
    assert info.package_json_path is not None
    assert info.package_lock_path is not None
    assert "react" in info.direct_dependencies
    assert "lodash" in info.direct_dependencies
    assert info.has_test_script is True
    assert info.has_build_script is True
    assert info.has_lint_script is True
    assert info.errors == []


def test_missing_repo():
    info = inspect_repository("/this/path/does/not/exist")
    assert info.is_npm is False
    assert len(info.errors) > 0


def test_non_npm_dir(tmp_path):
    """Directory with no package.json should not be considered npm."""
    subprocess.run(["git", "init"], cwd=tmp_path, capture_output=True)
    info = inspect_repository(str(tmp_path))
    assert info.is_npm is False
    assert any("package.json" in e for e in info.errors)


def test_npm_overrides_detected(fake_npm_repo):
    pkg = json.loads((fake_npm_repo / "package.json").read_text())
    pkg["overrides"] = {"qs": "6.10.3"}
    (fake_npm_repo / "package.json").write_text(json.dumps(pkg))

    info = inspect_repository(str(fake_npm_repo))
    assert "qs" in info.npm_overrides


def test_monorepo_detected(tmp_path):
    pkg = {
        "name": "monorepo-root",
        "version": "1.0.0",
        "workspaces": ["packages/*"],
    }
    (tmp_path / "package.json").write_text(json.dumps(pkg))
    subprocess.run(["git", "init"], cwd=tmp_path, capture_output=True)

    (tmp_path / "packages" / "app").mkdir(parents=True)
    (tmp_path / "packages" / "app" / "package.json").write_text(
        json.dumps({"name": "app", "version": "1.0.0"})
    )

    info = inspect_repository(str(tmp_path))
    assert info.is_monorepo is True
    assert len(info.workspace_packages) >= 1


def test_summary_output(fake_npm_repo):
    info = inspect_repository(str(fake_npm_repo))
    summary = repo_info_summary(info)
    assert "npm project" in summary
    assert "Git" in summary
