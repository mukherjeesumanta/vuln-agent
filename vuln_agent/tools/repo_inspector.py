"""
Repository Inspector — deterministic, no LLM.

Responsibilities:
  1. Validate the directory is a Git repository.
  2. Confirm it is an npm/Node.js project.
  3. Locate package.json, lock files, workspace configs.
  4. Detect monorepo structures (npm workspaces, Lerna, Nx).
  5. Check working tree cleanliness.
  6. Read and return parsed package.json content for later phases.
"""

from __future__ import annotations

import json
import logging
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class RepoInfo:
    """Everything the agent needs to know about the target repository."""

    root: Path
    is_git: bool = False
    is_npm: bool = False

    # Package files
    package_json_path: Optional[Path] = None
    package_lock_path: Optional[Path] = None
    shrinkwrap_path: Optional[Path] = None

    # Monorepo
    is_monorepo: bool = False
    workspace_packages: list[Path] = field(default_factory=list)

    # package.json parsed content
    package_json: dict = field(default_factory=dict)
    direct_dependencies: dict[str, str] = field(default_factory=dict)
    dev_dependencies: dict[str, str] = field(default_factory=dict)
    peer_dependencies: dict[str, str] = field(default_factory=dict)
    npm_overrides: dict[str, str] = field(default_factory=dict)

    # Git state
    current_branch: Optional[str] = None
    working_tree_clean: bool = False
    has_stash: bool = False
    remote_url: Optional[str] = None

    # Validation commands available
    has_test_script: bool = False
    has_build_script: bool = False
    has_lint_script: bool = False
    has_snyk_script: bool = False

    # Errors / warnings from inspection
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def inspect_repository(repo_path: str) -> RepoInfo:
    """
    Main entry point: fully inspect the repository at repo_path.
    Returns a RepoInfo dataclass. Never raises — errors are collected.
    """
    root = Path(repo_path).resolve()
    info = RepoInfo(root=root)

    if not root.exists():
        info.errors.append(f"Repository path does not exist: {root}")
        return info

    if not root.is_dir():
        info.errors.append(f"Path is not a directory: {root}")
        return info

    _check_git(info)
    _find_npm_files(info)
    _parse_package_json(info)
    _detect_monorepo(info)
    _check_git_state(info)

    return info


# ── Private helpers ───────────────────────────────────────────────────────────


def _run(cmd: list[str], cwd: Path, timeout: int = 30) -> tuple[str, str, int]:
    """Run a subprocess and return (stdout, stderr, returncode)."""
    try:
        result = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except subprocess.TimeoutExpired:
        return "", f"Command timed out after {timeout}s", 1
    except FileNotFoundError:
        return "", f"Command not found: {cmd[0]}", 1


def _check_git(info: RepoInfo) -> None:
    """Verify this is a Git repository."""
    git_dir = info.root / ".git"
    if git_dir.exists():
        info.is_git = True
        return

    # Might be a subdirectory of a Git repo — ask Git directly
    stdout, _, rc = _run(["git", "rev-parse", "--git-dir"], info.root)
    if rc == 0 and stdout:
        info.is_git = True
    else:
        info.errors.append(
            f"'{info.root}' does not appear to be a Git repository. "
            "Run 'git init' or check the path."
        )


def _find_npm_files(info: RepoInfo) -> None:
    """Locate package.json and lock files."""
    package_json = info.root / "package.json"
    if package_json.exists():
        info.is_npm = True
        info.package_json_path = package_json
    else:
        info.errors.append(
            f"No package.json found at {info.root}. "
            "This may not be an npm project, or you may need to specify a subdirectory."
        )
        return

    lock = info.root / "package-lock.json"
    if lock.exists():
        info.package_lock_path = lock

    shrinkwrap = info.root / "npm-shrinkwrap.json"
    if shrinkwrap.exists():
        info.shrinkwrap_path = shrinkwrap

    if not lock.exists() and not shrinkwrap.exists():
        info.warnings.append(
            "No package-lock.json or npm-shrinkwrap.json found. "
            "Dependency versions may not be deterministic. "
            "Run 'npm install' to generate a lockfile."
        )

    # Detect yarn / pnpm (we won't automate these, but warn)
    if (info.root / "yarn.lock").exists():
        info.warnings.append(
            "yarn.lock detected. This agent targets npm. "
            "Yarn-specific operations will not be performed."
        )
    if (info.root / "pnpm-lock.yaml").exists():
        info.warnings.append(
            "pnpm-lock.yaml detected. This agent targets npm. "
            "pnpm-specific operations will not be performed."
        )


def _parse_package_json(info: RepoInfo) -> None:
    """Parse package.json and extract dependency maps."""
    if not info.package_json_path:
        return

    try:
        raw = json.loads(info.package_json_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        info.errors.append(f"Cannot parse package.json: {exc}")
        return

    info.package_json = raw
    info.direct_dependencies = raw.get("dependencies", {})
    info.dev_dependencies = raw.get("devDependencies", {})
    info.peer_dependencies = raw.get("peerDependencies", {})

    # npm overrides (npm 8.3+) / resolutions (Yarn compat)
    info.npm_overrides = raw.get("overrides", raw.get("resolutions", {}))

    scripts = raw.get("scripts", {})
    info.has_test_script = "test" in scripts
    info.has_build_script = "build" in scripts
    info.has_lint_script = any(k in scripts for k in ("lint", "eslint", "tslint"))
    info.has_snyk_script = "snyk" in scripts


def _detect_monorepo(info: RepoInfo) -> None:
    """
    Detect common monorepo patterns:
      • npm workspaces  (package.json "workspaces" field)
      • Lerna           (lerna.json at root)
      • Nx              (nx.json at root)
      • Turborepo       (turbo.json at root)
    """
    if not info.package_json:
        return

    workspaces = info.package_json.get("workspaces")
    if workspaces:
        info.is_monorepo = True
        _resolve_workspace_packages(info, workspaces)

    if (info.root / "lerna.json").exists():
        info.is_monorepo = True
        lerna = json.loads((info.root / "lerna.json").read_text())
        packages_globs = lerna.get("packages", ["packages/*"])
        _resolve_workspace_packages(info, packages_globs)

    if (info.root / "nx.json").exists():
        info.is_monorepo = True
        info.warnings.append(
            "Nx monorepo detected. The agent will operate on the root package.json. "
            "Per-project packages are not individually analyzed in this version."
        )

    if (info.root / "turbo.json").exists():
        info.is_monorepo = True
        info.warnings.append(
            "Turborepo detected. The agent will operate on the root package.json."
        )


def _resolve_workspace_packages(info: RepoInfo, patterns: object) -> None:
    """Resolve glob patterns in workspace definitions to actual package dirs."""
    if isinstance(patterns, dict):
        # npm workspaces can be {"packages": [...], "nohoist": [...]}
        patterns = patterns.get("packages", [])

    if not isinstance(patterns, list):
        return

    import glob as glob_mod
    for pattern in patterns:
        matched = glob_mod.glob(str(info.root / pattern), recursive=True)
        for match in matched:
            pkg_path = Path(match)
            if (pkg_path / "package.json").exists():
                info.workspace_packages.append(pkg_path)


def _check_git_state(info: RepoInfo) -> None:
    """Get current branch, cleanliness, and remote URL."""
    if not info.is_git:
        return

    # Current branch
    stdout, _, rc = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], info.root)
    if rc == 0:
        info.current_branch = stdout

    # Working tree status
    stdout, _, rc = _run(["git", "status", "--porcelain"], info.root)
    if rc == 0:
        info.working_tree_clean = stdout == ""
        if not info.working_tree_clean:
            logger.info("Dirty working tree:\n%s", stdout)

    # Remote URL
    stdout, _, rc = _run(["git", "remote", "get-url", "origin"], info.root)
    if rc == 0:
        info.remote_url = stdout

    # Stash
    stdout, _, rc = _run(["git", "stash", "list"], info.root)
    if rc == 0:
        info.has_stash = bool(stdout)


def repo_info_summary(info: RepoInfo) -> str:
    """Human-readable summary of the repository inspection result."""
    lines = [
        f"Repository     : {info.root}",
        f"Git            : {'✓' if info.is_git else '✗'}",
        f"npm project    : {'✓' if info.is_npm else '✗'}",
        f"package.json   : {info.package_json_path or 'NOT FOUND'}",
        f"Lock file      : {info.package_lock_path or 'none'}",
        f"Monorepo       : {'✓' if info.is_monorepo else 'no'}",
        f"Workspaces     : {len(info.workspace_packages)}",
        f"Direct deps    : {len(info.direct_dependencies)}",
        f"Dev deps       : {len(info.dev_dependencies)}",
        f"Current branch : {info.current_branch or 'unknown'}",
        f"Working tree   : {'clean' if info.working_tree_clean else 'DIRTY'}",
        f"Remote         : {info.remote_url or 'none'}",
        f"Scripts        : test={'✓' if info.has_test_script else '✗'}  "
        f"build={'✓' if info.has_build_script else '✗'}  "
        f"lint={'✓' if info.has_lint_script else '✗'}",
    ]
    if info.errors:
        lines.append("")
        lines.append("ERRORS:")
        lines.extend(f"  ✗ {e}" for e in info.errors)
    if info.warnings:
        lines.append("")
        lines.append("WARNINGS:")
        lines.extend(f"  ⚠ {w}" for w in info.warnings)
    return "\n".join(lines)
