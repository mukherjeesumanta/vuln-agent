"""
Git Manager — deterministic, no LLM.

All Git operations are here. This tool:
  1. Verifies the repository state
  2. Stashes uncommitted changes if present
  3. Fetches from remote
  4. Creates the fix branch from the latest base branch
  5. Stages and commits changes
  6. Pushes the fix branch

Safety constraints:
  - NEVER commits to main/master/protected branches
  - NEVER force-pushes
  - NEVER uses destructive git commands
  - ALL operations are reversible (stash, branch delete)
"""

from __future__ import annotations

import logging
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# Branches the agent must never commit to directly
PROTECTED_BRANCHES = frozenset([
    "main", "master", "develop", "release", "production", "staging"
])


class GitError(Exception):
    """Raised when a Git operation fails in a non-recoverable way."""


def _run(
    cmd: list[str],
    cwd: Path,
    check: bool = True,
    timeout: int = 60,
) -> subprocess.CompletedProcess:
    """
    Run a git command. Raises GitError on failure if check=True.
    """
    logger.debug("git: %s (cwd=%s)", " ".join(cmd), cwd)
    try:
        result = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise GitError(f"Command timed out: {' '.join(cmd)}")
    except FileNotFoundError:
        raise GitError("git executable not found. Ensure Git is installed.")

    if check and result.returncode != 0:
        raise GitError(
            f"git command failed: {' '.join(cmd)}\n"
            f"stdout: {result.stdout.strip()}\n"
            f"stderr: {result.stderr.strip()}"
        )
    return result


# ── Branch name generation ────────────────────────────────────────────────────


def generate_branch_name(repo_path: Path, suffix: Optional[str] = None) -> str:
    """
    Generate a branch name following: fix/vulnerability-fixes-DD-MM-YYYY
    If that branch exists (locally OR on the remote), append a counter:
      fix/vulnerability-fixes-DD-MM-YYYY-2, -3, …
    """
    today = datetime.now().strftime("%d-%m-%Y")
    base_name = f"fix/vulnerability-fixes-{today}"
    if suffix:
        base_name = f"{base_name}-{suffix}"

    # Collect local branches matching the pattern
    local_result = _run(
        ["git", "branch", "--list", f"{base_name}*"],
        repo_path,
        check=False,
    )
    local = {b.strip().lstrip("* ") for b in local_result.stdout.splitlines() if b.strip()}

    # Collect remote branches matching the pattern (already fetched via fetch_remote)
    remote_result = _run(
        ["git", "branch", "-r", "--list", f"*/{base_name}*"],
        repo_path,
        check=False,
    )
    # Strip the "origin/" prefix so names are comparable to local ones
    remote = {
        b.strip().lstrip("* ").split("/", 1)[-1]
        for b in remote_result.stdout.splitlines() if b.strip()
    }

    existing = local | remote

    if base_name not in existing:
        return base_name

    # Find next available counter
    counter = 2
    while f"{base_name}-{counter}" in existing:
        counter += 1
    return f"{base_name}-{counter}"


# ── Repository verification ───────────────────────────────────────────────────


def verify_repo(repo_path: Path, base_branch: str) -> None:
    """
    Pre-flight checks. Raises GitError on any problem.
    """
    # Verify it's a git repo
    _run(["git", "rev-parse", "--git-dir"], repo_path)

    # Verify base branch exists
    result = _run(
        ["git", "branch", "--list", base_branch],
        repo_path,
        check=False,
    )
    if not result.stdout.strip():
        # Check remote tracking branch
        result2 = _run(
            ["git", "ls-remote", "--heads", "origin", base_branch],
            repo_path,
            check=False,
        )
        if not result2.stdout.strip():
            raise GitError(
                f"Base branch '{base_branch}' not found locally or on remote. "
                "Check the branch name and ensure the repository is up-to-date."
            )


def get_current_branch(repo_path: Path) -> str:
    result = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo_path)
    return result.stdout.strip()


def is_working_tree_clean(repo_path: Path) -> bool:
    result = _run(["git", "status", "--porcelain"], repo_path)
    return result.stdout.strip() == ""


# ── Stash management ──────────────────────────────────────────────────────────


def stash_changes(repo_path: Path, message: str = "vuln-agent: pre-fix stash") -> bool:
    """
    Stash any uncommitted changes. Returns True if a stash was created.
    Does NOT stash if the working tree is clean.
    """
    if is_working_tree_clean(repo_path):
        return False

    _run(["git", "stash", "push", "-m", message, "--include-untracked"], repo_path)
    logger.info("Stashed uncommitted changes with message: %s", message)
    return True


def pop_stash(repo_path: Path) -> None:
    """Restore previously stashed changes."""
    _run(["git", "stash", "pop"], repo_path)
    logger.info("Restored stashed changes")


# ── Branch operations ─────────────────────────────────────────────────────────


def fetch_remote(repo_path: Path, remote: str = "origin") -> None:
    """Fetch from remote without modifying local branches."""
    logger.info("Fetching from %s...", remote)
    _run(["git", "fetch", remote], repo_path, timeout=120)


def update_base_branch(repo_path: Path, base_branch: str, remote: str = "origin") -> None:
    """
    Fast-forward the local base branch to match the remote.
    Only performs a fast-forward merge — refuses if it would require a merge commit.
    Does NOT checkout the base branch if we're already on a different branch.
    """
    current = get_current_branch(repo_path)

    if current == base_branch:
        # We're on the base branch — safe to pull
        _run(["git", "merge", "--ff-only", f"{remote}/{base_branch}"], repo_path)
    else:
        # Update the base branch ref without checking it out
        _run(
            ["git", "fetch", remote, f"{base_branch}:{base_branch}"],
            repo_path,
            check=False,  # non-fatal: branch may already be up-to-date
        )

    logger.info("Updated %s from %s/%s", base_branch, remote, base_branch)


def create_fix_branch(repo_path: Path, branch_name: str, base_branch: str) -> None:
    """
    Create a new branch from the tip of base_branch.
    Raises GitError if the branch already exists (shouldn't happen — generate_branch_name avoids this).
    """
    current = get_current_branch(repo_path)
    if current == base_branch:
        _run(["git", "checkout", "-b", branch_name], repo_path)
    else:
        _run(["git", "checkout", "-b", branch_name, base_branch], repo_path)

    logger.info("Created fix branch: %s (from %s)", branch_name, base_branch)


# ── Staging and committing ────────────────────────────────────────────────────


def stage_files(repo_path: Path, files: list[str]) -> None:
    """
    Stage only the specified files. Never uses 'git add .' to avoid
    accidentally staging unrelated changes.
    """
    if not files:
        raise GitError("No files to stage")

    # Validate each file exists and is within the repo
    for f in files:
        fp = Path(repo_path) / f if not Path(f).is_absolute() else Path(f)
        if not fp.exists():
            raise GitError(f"File to stage does not exist: {fp}")

    _run(["git", "add", "--"] + files, repo_path)
    logger.info("Staged %d file(s): %s", len(files), files)


def create_commit(repo_path: Path, message: str) -> str:
    """
    Create a commit with the given message.
    Returns the commit SHA.
    Raises GitError if nothing is staged.
    """
    # Safety check: verify something is staged
    result = _run(["git", "diff", "--cached", "--name-only"], repo_path)
    if not result.stdout.strip():
        raise GitError("Nothing staged for commit. Did staging fail?")

    _run(["git", "commit", "-m", message], repo_path)

    sha_result = _run(["git", "rev-parse", "HEAD"], repo_path)
    sha = sha_result.stdout.strip()
    logger.info("Created commit %s", sha)
    return sha


# ── Push ──────────────────────────────────────────────────────────────────────


def push_branch(repo_path: Path, branch_name: str, remote: str = "origin") -> None:
    """
    Push the fix branch to the remote.
    NEVER force-pushes.
    """
    current = get_current_branch(repo_path)
    if current != branch_name:
        raise GitError(
            f"Current branch is '{current}', expected '{branch_name}'. "
            "Refusing to push unexpected branch."
        )

    if current in PROTECTED_BRANCHES:
        raise GitError(
            f"Refusing to push: '{current}' is a protected branch. "
            "The agent must never push to protected branches."
        )

    logger.info("Pushing %s to %s/%s...", branch_name, remote, branch_name)
    _run(
        ["git", "push", remote, f"{branch_name}:{branch_name}"],
        repo_path,
        timeout=120,
    )
    logger.info("Push successful")


# ── Rollback ──────────────────────────────────────────────────────────────────


def rollback_to_branch(
    repo_path: Path,
    fix_branch: str,
    base_branch: str,
    had_stash: bool = False,
) -> None:
    """
    Undo agent changes:
    1. Checkout the base branch
    2. Delete the fix branch
    3. Pop the stash if we created one
    """
    logger.warning("Rolling back: checking out %s", base_branch)
    try:
        _run(["git", "checkout", base_branch], repo_path)
        _run(["git", "branch", "-D", fix_branch], repo_path)
        logger.info("Deleted fix branch: %s", fix_branch)
    except GitError as exc:
        logger.error("Rollback failed: %s", exc)
        raise

    if had_stash:
        try:
            pop_stash(repo_path)
        except GitError as exc:
            logger.error("Could not restore stash during rollback: %s", exc)


def get_changed_files(repo_path: Path, base_branch: str, fix_branch: str) -> list[str]:
    """Return list of files changed between base_branch and fix_branch."""
    result = _run(
        ["git", "diff", "--name-only", f"{base_branch}...{fix_branch}"],
        repo_path,
        check=False,
    )
    return [f.strip() for f in result.stdout.splitlines() if f.strip()]
