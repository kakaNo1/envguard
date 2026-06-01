import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from rich.text import Text

from . import scanner, __version__

console = Console()

SEVERITY_COLORS = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "dim yellow",
    "info": "dim",
}

SEVERITY_ICONS = {
    "critical": "CRIT",
    "high": "HIGH",
    "medium": "MED ",
    "low": "LOW ",
    "info": "INFO",
}


def cmd_scan(args: argparse.Namespace) -> None:
    target = Path(args.path).resolve()

    console.print(Panel.fit(
        f"[bold]EnvGuard[/] v{__version__} — Scanning [cyan]{target}[/]",
        border_style="blue",
    ))

    result = scanner.scan(target)

    console.print(f"\n  Files scanned: [bold]{result.files_scanned}[/]")
    console.print(f"  .gitignore:    {'[green]✓[/]' if result.gitignore_present else '[red]✗[/]'}")
    console.print(f"  Covers .env:   {'[green]✓[/]' if result.gitignore_covers_env else '[red]✗[/]'}")

    if not result.findings:
        console.print("\n[bold green]✓ No issues found![/]")
        return

    table = Table(show_header=True, header_style="bold white", box=box.SIMPLE)
    table.add_column("Severity", style="bold", width=7)
    table.add_column("File", style="cyan")
    table.add_column("Line", justify="right", width=5)
    table.add_column("Issue")

    for f in result.findings:
        sev_color = SEVERITY_COLORS.get(f.severity, "white")
        sev_icon = SEVERITY_ICONS.get(f.severity, f.severity.upper())
        table.add_row(
            f"[{sev_color}]{sev_icon}[/]",
            f.file,
            str(f.line) if f.line > 0 else "—",
            f.message,
        )

    console.print(f"\n[bold]Findings:[/] [red]{result.critical_count} critical[/], "
                  f"[yellow]{result.high_count} high[/], "
                  f"[dim]{len(result.findings) - result.critical_count - result.high_count} other[/]")
    console.print(table)

    if not result.ok:
        console.print("\n[yellow]⚠ Run [bold]envguard fix[/] to auto-fix common issues.[/]")


def cmd_fix(args: argparse.Namespace) -> None:
    target = Path(args.path).resolve()
    changes = []

    result = scanner.scan(target)
    if not result.gitignore_covers_env or not result.gitignore_present:
        if scanner.fix_gitignore(target):
            changes.append("Added .env* to .gitignore")
    else:
        console.print("[dim].gitignore already covers .env files.[/]")

    if args.untrack:
        untracked = scanner.git_untrack_env_files(target)
        for f in untracked:
            changes.append(f"Untracked {f} (git rm --cached)")

    if changes:
        console.print("[green]Fixed:[/]")
        for c in changes:
            console.print(f"  • {c}")
    else:
        console.print("[dim]Nothing to fix.[/]")

    result2 = scanner.scan(target)
    if result2.ok:
        console.print("\n[bold green]✓ All critical/high issues resolved.[/]")
    else:
        console.print(f"\n[yellow]{result2.critical_count + result2.high_count} issues remain — review manually.[/]")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="envguard",
        description="Scan .env files for security risks.",
    )
    parser.add_argument("--version", action="version", version=f"envguard {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="Scan a project directory")
    p_scan.add_argument("path", nargs="?", default=".", help="Project path (default: current dir)")
    p_scan.set_defaults(func=cmd_scan)

    p_fix = sub.add_parser("fix", help="Auto-fix common issues")
    p_fix.add_argument("path", nargs="?", default=".", help="Project path (default: current dir)")
    p_fix.add_argument("--untrack", action="store_true", help="Also git rm --cached tracked .env files")
    p_fix.set_defaults(func=cmd_fix)

    args = parser.parse_args()

    if args.command is None:
        cmd_scan(args)
    else:
        args.func(args)