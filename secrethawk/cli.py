"""CLI for SecretHawk."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from . import __version__
from .config import build_rules, load_config
from .git import install_pre_push_hook, scan_git_history, scan_git_staged
from .models import ScanResult, Severity
from .output import FORMATTERS, format_result
from .scanner import Scanner


def _get_exit_code(result: ScanResult, min_severity: Severity) -> int:
    """Determine exit code based on findings and severity threshold.

    Args:
        result: Scan result.
        min_severity: Minimum severity to fail on.

    Returns:
        0 if clean or below threshold, 1 if findings above threshold.
    """
    if not result.has_findings:
        return 0

    severity_order = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    min_level = severity_order[min_severity]

    for finding in result.findings:
        if severity_order[finding.severity] >= min_level:
            return 1

    return 0


@click.group()
@click.version_option(__version__, prog_name="secrethawk")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """SecretHawk - Comprehensive secret detection and prevention CLI.

    Scans files, directories, and git history for leaked secrets,
    API keys, tokens, and high-entropy strings.
    """
    ctx.ensure_object(dict)


@cli.command()
@click.argument("target", default=".")
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(list(FORMATTERS.keys())),
    default="text",
    help="Output format.",
)
@click.option(
    "-s",
    "--min-severity",
    type=click.Choice(["info", "low", "medium", "high", "critical"]),
    default="low",
    help="Minimum severity to report.",
)
@click.option("--max-commits", type=int, default=100, help="Maximum commits to scan (git history).")
@click.option("--author", type=str, default=None, help="Filter git history by author.")
@click.option("--no-color", is_flag=True, help="Disable colored output.")
@click.option(
    "-c",
    "--config",
    "config_path",
    type=click.Path(exists=True),
    default=None,
    help="Config file path.",
)
@click.option("--ext", type=str, default=None, help="Comma-separated file extensions to scan.")
@click.option("-q", "--quiet", is_flag=True, help="Only output findings, no summary.")
@click.pass_context
def scan(
    ctx: click.Context,
    target: str,
    output_format: str,
    min_severity: str,
    max_commits: int,
    author: str | None,
    no_color: bool,
    config_path: str | None,
    ext: str | None,
    quiet: bool,
) -> None:
    """Scan files or git history for secrets.

    TARGET can be a file, directory, or 'git-history' to scan git history.

    Examples:

        secrethawk scan .

        secrethawk scan src/ --format json

        secrethawk scan git-history --max-commits 50

        secrethawk scan --staged
    """
    # Load config
    config = load_config(config_path)
    rules = build_rules(config)
    min_sev = Severity(min_severity)

    # Build extensions filter
    extensions = None
    if ext:
        extensions = {"." + e.strip().lstrip(".") for e in ext.split(",")}

    # Create scanner
    scanner = Scanner(
        rules=rules,
        ignore_patterns=config.ignore_patterns,
        max_file_size=config.max_file_size,
        min_entropy=config.min_entropy,
    )

    # Determine scan type
    if target == "git-history":
        result = scan_git_history(
            directory=".",
            scanner=scanner,
            max_commits=max_commits,
            author_filter=author,
        )
    elif target == "staged":
        result = scan_git_staged(directory=".", scanner=scanner)
    else:
        target_path = Path(target)
        if target_path.is_file():
            result = scanner.scan_file(str(target_path))
        elif target_path.is_dir():
            result = scanner.scan_directory(str(target_path), extensions=extensions)
        else:
            click.echo(f"Error: Target not found: {target}", err=True)
            sys.exit(2)

    # Filter by severity
    severity_order = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    min_level = severity_order[min_sev]
    result.findings = [f for f in result.findings if severity_order[f.severity] >= min_level]

    # Output
    use_color = not no_color and sys.stdout.isatty() and output_format == "text"
    output = format_result(result, fmt=output_format, use_color=use_color)
    click.echo(output)

    # Exit code
    sys.exit(_get_exit_code(result, min_sev))


@cli.command()
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(list(FORMATTERS.keys())),
    default="text",
    help="Output format.",
)
@click.option(
    "-s",
    "--min-severity",
    type=click.Choice(["info", "low", "medium", "high", "critical"]),
    default="low",
    help="Minimum severity to report.",
)
@click.option("--no-color", is_flag=True, help="Disable colored output.")
@click.pass_context
def staged(
    ctx: click.Context,
    output_format: str,
    min_severity: str,
    no_color: bool,
) -> None:
    """Scan currently staged files for secrets.

    Convenient shortcut for `secrethawk scan staged`.
    """
    ctx.invoke(
        scan,
        target="staged",
        output_format=output_format,
        min_severity=min_severity,
        no_color=no_color,
        max_commits=0,
        author=None,
        config_path=None,
        ext=None,
        quiet=False,
    )


@cli.command("git-history")
@click.option("-n", "--max-commits", type=int, default=100, help="Maximum commits to scan.")
@click.option("--author", type=str, default=None, help="Filter by author.")
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(list(FORMATTERS.keys())),
    default="text",
    help="Output format.",
)
@click.option(
    "-s",
    "--min-severity",
    type=click.Choice(["info", "low", "medium", "high", "critical"]),
    default="low",
    help="Minimum severity to report.",
)
@click.option("--no-color", is_flag=True, help="Disable colored output.")
@click.pass_context
def git_history_cmd(
    ctx: click.Context,
    max_commits: int,
    author: str | None,
    output_format: str,
    min_severity: str,
    no_color: bool,
) -> None:
    """Scan git history for secrets.

    Examines the diff of each commit to find leaked secrets.
    """
    ctx.invoke(
        scan,
        target="git-history",
        output_format=output_format,
        min_severity=min_severity,
        max_commits=max_commits,
        author=author,
        no_color=no_color,
        config_path=None,
        ext=None,
        quiet=False,
    )


@cli.command()
@click.option("--force", is_flag=True, help="Overwrite existing hook.")
@click.pass_context
def install_hook(ctx: click.Context, force: bool) -> None:
    """Install a pre-push git hook.

    The hook will scan staged changes for secrets before each push.
    """
    success, message = install_pre_push_hook(force=force)
    if success:
        click.echo(f"✅ {message}")
    else:
        click.echo(f"❌ {message}", err=True)
        sys.exit(1)


@cli.command()
@click.option(
    "-s",
    "--min-severity",
    type=click.Choice(["info", "low", "medium", "high", "critical"]),
    default="medium",
    help="Minimum severity to report.",
)
@click.pass_context
def rules_cmd(ctx: click.Context, min_severity: str) -> None:
    """List all detection rules.

    Shows the built-in rules and their severity levels.
    """
    min_sev = Severity(min_severity)
    config = load_config()
    rules = build_rules(config)

    severity_order = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    min_level = severity_order[min_sev]

    filtered = [r for r in rules if severity_order[r.severity] >= min_level]

    click.echo(f"SecretHawk Rules ({len(filtered)} rules)")
    click.echo("=" * 60)

    for rule in sorted(filtered, key=lambda r: (-severity_order[r.severity], r.id)):
        sev = rule.severity.value.upper()
        tags = ", ".join(rule.tags) if rule.tags else "none"
        click.echo(f"  [{sev:8s}] {rule.id}")
        click.echo(f"            {rule.description}")
        click.echo(f"            Tags: {tags}")
        click.echo()


@cli.command()
@click.argument("text_input", required=False)
@click.option(
    "-f",
    "--format",
    "output_format",
    type=click.Choice(list(FORMATTERS.keys())),
    default="text",
    help="Output format.",
)
@click.pass_context
def scan_text(ctx: click.Context, text_input: str | None, output_format: str) -> None:
    """Scan text input for secrets.

    Reads from stdin if no text is provided.

    Examples:

        echo "sk-1234567890abcdef" | secrethawk scan-text

        secrethawk scan-text "AKIA1234567890ABCDEF"
    """
    config = load_config()
    rules = build_rules(config)
    scanner = Scanner(rules=rules)

    if text_input:
        content = text_input
    else:
        if sys.stdin.isatty():
            click.echo("Reading from stdin (Ctrl+D to finish)...")
        content = sys.stdin.read()

    result = scanner.scan_content(content, "<stdin>")
    output = format_result(result, fmt=output_format, use_color=sys.stdout.isatty())
    click.echo(output)
    sys.exit(_get_exit_code(result, Severity.LOW))


def main() -> None:
    """Entry point."""
    cli()


if __name__ == "__main__":
    main()
