"""
CLI entry point for the vulnerability remediation agent.

Usage:
  python -m vuln_agent.cli run \\
    --repo-path /path/to/your/project \\
    --vuln-file /path/to/vulnerabilities.json \\
    --github-repo owner/repo \\
    --base-branch main

  python -m vuln_agent.cli run --help

Environment variables (required for LLM — IBM Consulting Advantage gateway):
  LLM_BASE_URL   — ICA gateway base URL (e.g. https://api.servicesessentials.ibm.com/v1)
  LLM_MODEL      — model id to use (e.g. gpt-5.4)
  LLM_API_KEY    — ICA developer API key (bearer token)
  LLM_MAX_TOKENS — max response tokens (default: 4096)

Other environment variables:
  GITHUB_TOKEN    — GitHub PR creation (required for Phase 8)
  AUTO_APPROVE    — "true" to skip human gate (default: false)
  CREATE_DRAFT_PR — "true" to create draft PRs (default: true)
  BASE_BRANCH     — base branch name (default: main)
"""

from __future__ import annotations

import io
import logging
import sys
from pathlib import Path

import typer
from langchain_core.runnables import RunnableConfig
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm
from rich.table import Table

from vuln_agent.agents.workflow import build_graph
from vuln_agent.config.settings import get_config
from vuln_agent.models.state import AgentState
from vuln_agent.models.vulnerability import RemediationPlan

# ── Setup ─────────────────────────────────────────────────────────────────────

# Force UTF-8 on Windows so Unicode characters (e.g. ⚠ •) render correctly
# in the legacy Windows console (cp1252 cannot encode them).
if sys.platform == "win32":
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if isinstance(sys.stderr, io.TextIOWrapper):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

app = typer.Typer(
    name="vuln-agent",
    help="Automated npm dependency vulnerability remediation agent",
    add_completion=False,
)
console = Console()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


# ── Helper: display plan for human review ─────────────────────────────────────


def _display_plan(plan: RemediationPlan) -> None:
    console.print()
    console.rule("[bold yellow]Remediation Plan — AWAITING APPROVAL[/bold yellow]")

    table = Table(
        "Package", "Current", "Target", "Action", "Confidence",
        "Breaking?", "Human Req?", "Severities",
        show_header=True, header_style="bold cyan",
    )

    for item in plan.items:
        breaking = "[red]YES[/red]" if item.breaking_change_risk else "[green]no[/green]"
        human = "[red]YES[/red]" if item.requires_human_approval else "[green]no[/green]"
        table.add_row(
            item.package_name,
            item.current_version,
            item.target_version or "N/A",
            item.action.value,
            item.confidence.value,
            breaking,
            human,
            item.severity.value.upper(),
        )

    console.print(table)

    if plan.unresolved_vulnerabilities:
        console.print()
        console.print(Panel(
            "\n".join(
                f"• [bold]{v.package_name}[/bold] ({v.installed_version}): "
                f"{v.manual_review_reason or 'No automated fix available'}"
                for v in plan.unresolved_vulnerabilities
            ),
            title="[yellow]⚠ Vulnerabilities requiring manual review[/yellow]",
        ))

    console.print()
    console.print(f"[bold]Total vulnerabilities:[/bold] {plan.total_vulnerabilities}")
    console.print(f"[green]Auto-fixable:[/green] {plan.auto_fixable}")
    console.print(f"[yellow]Manual review required:[/yellow] {plan.manual_review_required}")
    console.print()


# ── Main run command ───────────────────────────────────────────────────────────


@app.command("run")
def run_agent(
    repo_path: str = typer.Option(
        ..., "--repo-path", "-r",
        help="Absolute path to the target Git repository",
    ),
    vuln_file: str = typer.Option(
        ..., "--vuln-file", "-v",
        help="Path to Snyk JSON or CSV vulnerability export",
    ),
    github_repo: str = typer.Option(
        "", "--github-repo", "-g",
        help="GitHub repository in 'owner/repo' format",
        envvar="GITHUB_REPO",
    ),
    base_branch: str = typer.Option(
        "main", "--base-branch", "-b",
        help="Base branch to fork from and PR into",
        envvar="BASE_BRANCH",
    ),
    auto_approve: bool = typer.Option(
        False, "--auto-approve",
        help="Skip human approval gate (use in CI only)",
        envvar="AUTO_APPROVE",
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run",
        help="Analyze and plan only — do not modify the repository",
    ),
) -> None:
    """
    Analyze npm vulnerabilities and create a PR with automated fixes.
    """
    console.rule("[bold blue]vuln-agent — Dependency Vulnerability Remediation[/bold blue]")

    # ── Load config ────────────────────────────────────────────────────────────
    cfg = get_config()
    if auto_approve:
        cfg.auto_approve = True

    # ── Pre-flight: check API key ──────────────────────────────────────────────
    try:
        cfg.get_llm()
    except ValueError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(1)

    # ── Initial state ──────────────────────────────────────────────────────────
    initial_state = AgentState(
        repo_path=str(Path(repo_path).resolve()),
        vuln_file_path=str(Path(vuln_file).resolve()),
        base_branch=base_branch,
        github_repo=github_repo or cfg.github_repo,
        remote_name=cfg.remote_name,
        auto_approve=auto_approve or cfg.auto_approve,
    )

    # ── Build graph ────────────────────────────────────────────────────────────
    # Use human approval interrupt unless auto_approve
    interrupt_for_approval = not (auto_approve or cfg.auto_approve)
    graph = build_graph(interrupt_for_approval=interrupt_for_approval)
    thread_config: RunnableConfig = {"configurable": {"thread_id": "vuln-agent-run", "agent_config": cfg}}

    console.print(f"[dim]Repository:[/dim] {initial_state.repo_path}")
    console.print(f"[dim]Vuln file :[/dim] {initial_state.vuln_file_path}")
    console.print(f"[dim]Base branch:[/dim] {initial_state.base_branch}")
    console.print(f"[dim]GitHub repo:[/dim] {initial_state.github_repo or '(not set — PR will be skipped)'}")
    console.print()

    # ── Phase 1–3: Run up to the approval gate ────────────────────────────────
    console.print("[bold]Running analysis phases...[/bold]")

    final_state = initial_state
    interrupted = False

    for event in graph.stream(
        initial_state.model_dump(),
        config=thread_config,
        stream_mode="values",
    ):
        # Update our view of the state
        if isinstance(event, dict):
            final_state = AgentState(**{**final_state.model_dump(), **event})

        # Check if we've been interrupted (human approval gate)
        graph_state = graph.get_state(thread_config)
        if graph_state.next and "human_approval" in graph_state.next:
            interrupted = True
            break

    # ── Fatal error check ─────────────────────────────────────────────────────
    if final_state.error:
        console.print(Panel(
            f"[red]{final_state.error}[/red]",
            title="[red]Fatal Error[/red]",
        ))
        raise typer.Exit(1)

    # ── Human approval gate ────────────────────────────────────────────────────
    if interrupted and final_state.remediation_plan:
        _display_plan(final_state.remediation_plan)

        if dry_run:
            console.print("[yellow]Dry-run mode: stopping before any repository changes.[/yellow]")
            raise typer.Exit(0)

        approved = Confirm.ask(
            "[bold yellow]Approve this remediation plan and proceed?[/bold yellow]",
            default=False,
        )

        if not approved:
            console.print("[yellow]Plan rejected by user. No changes made.[/yellow]")
            raise typer.Exit(0)

        # Mark plan as approved and resume
        plan = final_state.remediation_plan
        plan.approved = True

        graph.update_state(
            thread_config,
            {"remediation_plan": plan, "auto_approve": True},
            as_node="human_approval",
        )

        # Resume graph from human_approval
        for event in graph.stream(
            None,
            config=thread_config,
            stream_mode="values",
        ):
            if isinstance(event, dict):
                final_state = AgentState(**{**final_state.model_dump(), **event})

    elif not interrupted and not dry_run:
        # auto_approve mode — graph already ran to completion
        pass

    # ── Final output ───────────────────────────────────────────────────────────
    console.print()

    if final_state.error:
        console.print(Panel(
            f"[red]{final_state.error}[/red]",
            title="[red]Agent Failed[/red]",
        ))
        raise typer.Exit(1)

    if final_state.pr_url:
        console.print(Panel(
            f"[green bold]✓ Pull Request created successfully![/green bold]\n\n"
            f"[link={final_state.pr_url}]{final_state.pr_url}[/link]\n\n"
            f"[dim]Commit: {final_state.commit_sha}[/dim]\n"
            f"[dim]Branch: {final_state.fix_branch}[/dim]",
            title="[green]Success[/green]",
        ))
    elif final_state.commit_sha:
        console.print(Panel(
            f"[yellow]Changes committed but PR not created.[/yellow]\n"
            f"[dim]Branch: {final_state.fix_branch}[/dim]\n"
            f"[dim]Commit: {final_state.commit_sha}[/dim]\n\n"
            f"Set GITHUB_REPO to enable PR creation.",
            title="[yellow]Partial Success[/yellow]",
        ))
    elif final_state.rollback_performed:
        console.print(Panel(
            "[red]Validation failed. Changes were rolled back.[/red]\n"
            "Review the output above and fix the issues manually.",
            title="[red]Rolled Back[/red]",
        ))
    else:
        console.print("[yellow]Agent completed with no PR created.[/yellow]")


@app.command("parse")
def parse_only(
    vuln_file: str = typer.Argument(..., help="Path to Snyk JSON or CSV file"),
) -> None:
    """
    Parse a vulnerability file and display results without modifying anything.
    Useful for verifying your Snyk export format is supported.
    """
    from vuln_agent.tools.parser import parse_vulnerabilities, deduplicate_vulnerabilities

    vulns, errors = parse_vulnerabilities(vuln_file)
    vulns = deduplicate_vulnerabilities(vulns)

    if errors:
        for err in errors:
            console.print(f"[red]Parse error:[/red] {err}")

    if not vulns:
        console.print("[yellow]No vulnerabilities found.[/yellow]")
        return

    table = Table(
        "ID", "Package", "Installed", "Fixed", "Severity", "Type",
        show_header=True, header_style="bold cyan",
    )
    for v in vulns:
        sev_color = {
            "critical": "red",
            "high": "orange3",
            "medium": "yellow",
            "low": "green",
        }.get(v.severity.value, "white")

        table.add_row(
            v.vuln_id[:30],
            v.package_name,
            v.installed_version,
            v.fixed_version or "N/A",
            f"[{sev_color}]{v.severity.value.upper()}[/{sev_color}]",
            v.dependency_type.value,
        )

    console.print(table)
    console.print(f"\n[bold]Total: {len(vulns)} vulnerabilities[/bold]")


@app.command("inspect")
def inspect_repo(
    repo_path: str = typer.Argument(..., help="Path to the repository"),
) -> None:
    """Inspect a repository and display its structure."""
    from vuln_agent.tools.repo_inspector import inspect_repository, repo_info_summary

    info = inspect_repository(repo_path)
    console.print(Panel(repo_info_summary(info), title="Repository Inspection"))


def main() -> None:
    app()


if __name__ == "__main__":
    main()
