"""
Tests for git_manager safety constraints.
"""

import subprocess
from pathlib import Path

import pytest

from vuln_agent.tools import git_manager


@pytest.fixture
def git_repo(tmp_path):
    """Minimal git repo with one commit."""
    subprocess.run(["git", "init"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@t.com"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, capture_output=True)

    readme = tmp_path / "README.md"
    readme.write_text("# Test repo")
    subprocess.run(["git", "add", "."], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=tmp_path, capture_output=True)

    return tmp_path


def test_generate_branch_name(git_repo):
    name = git_manager.generate_branch_name(git_repo)
    assert name.startswith("fix/vulnerability-fixes-")
    import re
    assert re.match(r"fix/vulnerability-fixes-\d{2}-\d{2}-\d{4}", name)


def test_branch_name_unique_if_exists(git_repo):
    """If the base branch name exists, a counter is appended."""
    from datetime import datetime
    today = datetime.now().strftime("%d-%m-%Y")
    base = f"fix/vulnerability-fixes-{today}"

    subprocess.run(["git", "checkout", "-b", base], cwd=git_repo, capture_output=True)
    subprocess.run(["git", "checkout", "master"], cwd=git_repo, capture_output=True)

    name = git_manager.generate_branch_name(git_repo)
    assert name == f"{base}-2"


def test_create_fix_branch(git_repo):
    branch = git_manager.generate_branch_name(git_repo)
    base = git_manager.get_current_branch(git_repo)
    git_manager.create_fix_branch(git_repo, branch, base)
    assert git_manager.get_current_branch(git_repo) == branch


def test_working_tree_clean(git_repo):
    assert git_manager.is_working_tree_clean(git_repo) is True


def test_stash_and_pop(git_repo):
    dirty_file = git_repo / "dirty.txt"
    dirty_file.write_text("uncommitted change")
    assert git_manager.is_working_tree_clean(git_repo) is False

    stashed = git_manager.stash_changes(git_repo)
    assert stashed is True
    assert git_manager.is_working_tree_clean(git_repo) is True

    git_manager.pop_stash(git_repo)
    assert git_manager.is_working_tree_clean(git_repo) is False


def test_push_refuses_protected_branch(git_repo):
    """Agent must never push to main/master."""
    current = git_manager.get_current_branch(git_repo)
    # current will be 'master' or 'main' in a fresh repo
    assert current in git_manager.PROTECTED_BRANCHES

    with pytest.raises(git_manager.GitError, match="protected branch"):
        git_manager.push_branch(git_repo, current)


def test_stage_missing_file_raises(git_repo):
    with pytest.raises(git_manager.GitError, match="does not exist"):
        git_manager.stage_files(git_repo, ["nonexistent_file.txt"])


def test_commit_without_staging_raises(git_repo):
    with pytest.raises(git_manager.GitError, match="Nothing staged"):
        git_manager.create_commit(git_repo, "should fail")
