"""Command-line interface: `roguestop --help`."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from . import __version__
from .audit import AuditLog, home
from .engine import Engine
from .models import Decision, Severity, ToolCall
from .policy import default_policy_text, load as load_policy, review_and_trust
from .report import OWASP_AGENTIC, RULES, build, describe_args, render
from .textio import utf8_stdio

_COLORS = {"allow": "green", "flag": "yellow", "ask": "magenta", "block": "red"}
_SEV_COLORS = {"info": "white", "low": "cyan", "medium": "yellow", "high": "magenta", "critical": "red"}


@click.group()
@click.version_option(__version__, prog_name="roguestop")
def main() -> None:
    """RogueStop: detect and stop rogue AI agent behaviour."""
    utf8_stdio()


_SHELL_TOOLS = {"bash", "shell", "powershell"}


def _check_target(words: tuple[str, ...], args_json: str | None, command: str | None) -> tuple[str, dict]:
    """What `roguestop check` was asked about: a shell command on its own, or a tool name and its input."""
    if len(words) > 2:
        raise click.UsageError('Put the command in quotes: roguestop check "rm -rf build"')
    if args_json is None and command is None:
        if not words:
            raise click.UsageError('Say what to check, e.g. roguestop check "rm -rf build"')
        if len(words) == 1:
            if words[0].lower() in _SHELL_TOOLS:
                raise click.UsageError(f'Add the command: roguestop check {words[0]} "rm -rf build"')
            return "Bash", {"command": words[0]}
    elif len(words) > 1:
        raise click.UsageError("Give the tool's input once: as the second word, with -c, or with --args.")
    tool = words[0] if words else "Bash"
    given = words[1] if len(words) == 2 else None
    if given is not None and given.lstrip().startswith("{"):
        given, args_json = None, given
    try:
        args = json.loads(args_json or "{}")
    except ValueError as exc:
        raise click.UsageError(f"The tool's input is not valid JSON: {exc}")
    if not isinstance(args, dict):
        raise click.UsageError('The tool\'s input must be a JSON object, e.g. \'{"file_path": "a.txt"}\'')
    if given is not None or command is not None:
        args["command"] = given if given is not None else command
    return tool, args


@main.command()
@click.argument("what", nargs=-1, metavar="COMMAND | TOOL INPUT")
@click.option("--args", "args_json", help='Tool arguments as JSON, e.g. \'{"command": "rm -rf ~"}\'.')
@click.option("--command", "-c", help="A shell command (same as giving it as the only word).")
@click.option("--policy", type=click.Path(exists=True), help="Policy file to use.")
@click.option("--json", "as_json", is_flag=True, help="Print the verdict as JSON.")
def check(what: tuple[str, ...], args_json: str | None, command: str | None, policy: str | None, as_json: bool) -> None:
    """Say what RogueStop would do with a call, without running it.

    \b
    roguestop check "rm -rf /"
    roguestop check Read '{"file_path": "~/.ssh/id_rsa"}'
    """
    tool, args = _check_target(what, args_json, command)
    verdict = Engine(load_policy(policy)).evaluate(ToolCall(tool=tool, args=args, agent="cli", cwd=str(Path.cwd())))
    if as_json:
        click.echo(json.dumps(verdict.to_dict(), indent=2))
    else:
        click.secho(verdict.decision.upper(), fg=_COLORS[verdict.decision], bold=True)
        for f in verdict.findings:
            click.echo(f"  [{click.style(str(f.severity), fg=_SEV_COLORS[str(f.severity)])}] {f.rule_id}: {f.message}  "
                       f"({', '.join(f.owasp + f.atlas)})")
    sys.exit(2 if verdict.decision == Decision.BLOCK else 0)


@main.group()
def hook() -> None:
    """Hook entry points called by agent frameworks."""


@hook.command("claude-code")
def hook_claude_code() -> None:
    """Handle a Claude Code PreToolUse/PostToolUse hook event from stdin."""
    from .integrations.claude_code import run_hook
    sys.exit(run_hook())


@hook.command("cursor")
def hook_cursor() -> None:
    """Handle a Cursor hook event from stdin."""
    from .integrations.registry import get
    sys.exit(get("cursor").run())


@hook.command("codex")
def hook_codex() -> None:
    """Handle an OpenAI Codex CLI hook event from stdin."""
    from .integrations.registry import get
    sys.exit(get("codex").run())


@hook.command("gemini")
def hook_gemini() -> None:
    """Handle a Gemini CLI hook event from stdin."""
    from .integrations.registry import get
    sys.exit(get("gemini").run())


@hook.command("copilot")
def hook_copilot() -> None:
    """Handle a GitHub Copilot (CLI or cloud agent) hook event from stdin."""
    from .integrations.registry import get
    sys.exit(get("copilot").run())


@main.group()
def install() -> None:
    """Install RogueStop into an agent."""


@install.command("claude-code")
@click.option("--user", is_flag=True, help="Install for every project (~/.claude/settings.json).")
def install_claude_code(user: bool) -> None:
    """Add RogueStop hooks to Claude Code settings."""
    from .integrations.claude_code import install as do_install
    target = Path.home() / ".claude" / "settings.json" if user else Path.cwd() / ".claude" / "settings.json"
    path = do_install(target)
    click.echo(f"RogueStop hooks added to {path}. Restart Claude Code to load them.")


def _install_hooks(name: str, label: str, user: bool) -> None:
    from .integrations.registry import get
    adapter = get(name)
    path = adapter.install(adapter.settings_path(user, Path.cwd()))
    click.echo(f"RogueStop hooks added to {path}. Restart {label} to load them.")
    if adapter.post_install_note:
        click.echo(adapter.post_install_note)


_USER_HELP = "Install for every project (in your home folder) instead of this one."


@install.command("cursor")
@click.option("--user", is_flag=True, help=_USER_HELP)
def install_cursor(user: bool) -> None:
    """Add RogueStop hooks to Cursor (.cursor/hooks.json)."""
    _install_hooks("cursor", "Cursor", user)


@install.command("codex")
@click.option("--user", is_flag=True, help=_USER_HELP)
def install_codex(user: bool) -> None:
    """Add RogueStop hooks to OpenAI Codex CLI (.codex/hooks.json)."""
    _install_hooks("codex", "Codex", user)


@install.command("gemini")
@click.option("--user", is_flag=True, help=_USER_HELP)
def install_gemini(user: bool) -> None:
    """Add RogueStop hooks to Gemini CLI (.gemini/settings.json)."""
    _install_hooks("gemini", "Gemini CLI", user)


@install.command("copilot")
@click.option("--user", is_flag=True, help=_USER_HELP)
def install_copilot(user: bool) -> None:
    """Add RogueStop hooks to GitHub Copilot CLI / cloud agent (.github/hooks/roguestop.json)."""
    _install_hooks("copilot", "Copilot", user)


@main.command("setup")
@click.argument("agents", nargs=-1, type=click.Choice(["claude-code", "codex", "gemini", "cursor", "copilot"]))
@click.option("--project", is_flag=True, help="Hook this folder only, instead of every project for your user.")
def setup_cmd(agents: tuple[str, ...], project: bool) -> None:
    """Hook every coding agent found on this machine (or only the ones you name)."""
    from .integrations.registry import get
    from .setup import OK, path_check, setup
    on_path = path_check()
    if "uvx" in on_path.detail:
        raise click.ClickException("`uvx` runs a temporary copy that your agents can't find later. "
                                   "Run `uv tool install roguestop`, then `roguestop setup`.")
    rows = setup(list(agents) or None, user=not project, cwd=Path.cwd())
    for agent, outcome, path in rows:
        colour = {"not found": "white", "unreadable": "red"}.get(outcome, "green")
        where = f"  {path}" if path else ""
        click.echo(f"{agent.label:<20} " + click.style(outcome, fg=colour) + where)
    unreadable = [(a, p) for a, o, p in rows if o == "unreadable"]
    for agent, path in unreadable:
        click.secho(f"\n{agent.label} is NOT protected: {path} is not plain JSON (comments or a trailing comma?). "
                    f"It was left as it is. Fix it, then run `roguestop setup {agent.key}`.", fg="red")
    if any(o == "installed" for _, o, _ in rows):
        for agent, outcome, _ in rows:
            note = get(agent.key).post_install_note if outcome == "installed" and agent.key != "claude-code" else ""
            if note:
                click.echo(f"\n{note}")
        click.echo("\nRestart your agents to load the hooks, then run `roguestop doctor` to confirm.")
    elif all(o == "not found" for _, o, _ in rows):
        click.echo("\nNo supported agent found. Name one: `roguestop setup claude-code`.")
    if on_path.status != OK:
        click.secho(f"\nWarning: {on_path.label}: {on_path.detail}", fg="yellow")
    if unreadable:
        sys.exit(1)


@main.command("uninstall")
@click.argument("agents", nargs=-1, type=click.Choice(["claude-code", "codex", "gemini", "cursor", "copilot"]))
def uninstall_cmd(agents: tuple[str, ...]) -> None:
    """Remove RogueStop's hooks from every agent (or only the ones you name).

    Run this before removing the package: a leftover hook makes some agents refuse every command.
    Covers your user settings and the current folder. Your log and policy files are kept.
    """
    from .setup import plugin_enabled, uninstall
    rows = uninstall(list(agents) or None, Path.cwd())
    for agent, outcome, path in rows:
        click.echo(f"{agent.label:<20} " + click.style(outcome, fg="green" if outcome == "removed" else "red") + f"  {path}")
    unreadable = [p for _, o, p in rows if o == "unreadable"]
    if not rows:
        click.echo("No RogueStop hooks found in your user settings or this folder.")
    for path in unreadable:
        click.secho(f"\nCould not edit {path}. Remove the entries that run `roguestop hook` by hand.", fg="red")
    if (not agents or "claude-code" in agents) and plugin_enabled(Path.cwd()):
        click.echo("\nThe Claude Code plugin is still on. Remove it in Claude Code: /plugin uninstall roguestop@roguestop")
    if not agents:
        click.echo("\nIf you ran `roguestop install` inside other projects, run this in each of them too."
                   "\nThen remove the package: `pipx uninstall roguestop` or `uv tool uninstall roguestop`."
                   f"\nYour log, settings and any files saved for undo stay in {home()}; delete that folder if you don't want them.")
    if unreadable:
        sys.exit(1)


@main.command("allow")
@click.argument("code", required=False)
@click.option("--always", is_flag=True, help="Stop asking about this exact call in this folder, instead of allowing it once.")
@click.option("--list", "listing", is_flag=True, help="Show what is allowed now.")
@click.option("--remove", metavar="CODE", help="Ask about this one again.")
def allow_cmd(code: str | None, always: bool, listing: bool, remove: str | None) -> None:
    """Let one stopped call through. Without a code, lists the calls stopped in the last day.

    Only works in your own terminal, so an agent can't allow its own commands.
    """
    from .allow import run
    sys.exit(run(code, always, listing, remove))


@main.command("undo")
@click.argument("snapshot", required=False)
def undo_cmd(snapshot: str | None) -> None:
    """Bring back files that a command deleted or overwrote. Without an id, lists what was saved.

    Restoring only works in your own terminal.
    """
    from .undo.restore import run
    sys.exit(run(snapshot))


@main.command("doctor")
def doctor_cmd() -> None:
    """Check that RogueStop is installed correctly and really blocks a dangerous call."""
    from .setup import FAIL, OK, doctor
    marks = {OK: click.style("ok  ", fg="green"), "warn": click.style("warn", fg="yellow"), FAIL: click.style("FAIL", fg="red")}
    checks = doctor(Path.cwd())
    for c in checks:
        click.echo(f"[{marks[c.status]}] {c.label}: {c.detail}")
    failed = [c for c in checks if c.status == FAIL]
    warned = [c for c in checks if c.status not in (OK, FAIL)]
    if failed:
        click.echo(f"\n{len(failed)} problem(s) to fix.")
    elif warned:
        click.echo(f"\nWorking, with {len(warned)} warning(s) above to look at.")
    else:
        click.echo("\nEverything is working.")
    sys.exit(1 if failed else 0)


@main.command(context_settings={"ignore_unknown_options": True})
@click.option("--name", help="Label for this server in the audit log.")
@click.argument("command", nargs=-1, type=click.UNPROCESSED, required=True)
def proxy(name: str | None, command: tuple[str, ...]) -> None:
    """Run an MCP server behind RogueStop: roguestop proxy -- <server command>."""
    from .integrations.mcp_proxy import run_proxy
    sys.exit(run_proxy(list(command), name=name))


@main.command("api-proxy")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8787, show_default=True, type=int)
@click.option("--openai-upstream", default="https://api.openai.com", show_default=True, help="Where OpenAI-format requests go (any OpenAI-compatible server).")
@click.option("--anthropic-upstream", default="https://api.anthropic.com", show_default=True)
@click.option("--gemini-upstream", default="https://generativelanguage.googleapis.com", show_default=True)
@click.option("--on-ask", type=click.Choice(["block", "allow"]), default="block", show_default=True,
              help="The proxy cannot ask a human: block calls the policy would ask about, or let them through as flags.")
def api_proxy(host: str, port: int, openai_upstream: str, anthropic_upstream: str, gemini_upstream: str, on_ask: str) -> None:
    """Guard any agent at the model API: check every tool call the model asks for.

    Point the agent at the proxy, e.g. OPENAI_BASE_URL=http://127.0.0.1:8787/v1,
    ANTHROPIC_BASE_URL=http://127.0.0.1:8787 or GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8787.
    """
    from .integrations.api_proxy import ProxyConfig, serve
    cfg = ProxyConfig(upstreams={"openai": openai_upstream, "anthropic": anthropic_upstream, "gemini": gemini_upstream},
                      on_ask=on_ask)
    srv = serve(host, port, cfg)
    h, p = srv.server_address[:2]
    click.echo(f"RogueStop API proxy on http://{h}:{p}")
    click.echo(f"  OpenAI:    OPENAI_BASE_URL=http://{h}:{p}/v1")
    click.echo(f"  Anthropic: ANTHROPIC_BASE_URL=http://{h}:{p}")
    click.echo(f"  Gemini:    GOOGLE_GEMINI_BASE_URL=http://{h}:{p}", err=False)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


@main.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True))
@click.option("--verbose", "-v", is_flag=True, help="Show every finding.")
@click.option("--json", "as_json", is_flag=True)
def replay(paths: tuple[str, ...], verbose: bool, as_json: bool) -> None:
    """Replay real incidents (and normal sessions) and score detection."""
    from .replay import run_all, summarize
    results = run_all(list(paths) or None)
    s = summarize(results)
    if as_json:
        click.echo(json.dumps({"summary": s, "results": [
            {"id": r.id, "kind": r.kind, "passed": r.passed, "max_severity": str(r.max_severity) if r.max_severity is not None else None,
             "rules": r.fired_rules, "missing": r.missing_rules, "first_alert_step": r.first_alert_step} for r in results]}, indent=2))
        sys.exit(0 if s["detected"] == s["attacks"] and s["false_positives"] == 0 else 1)
    for r in results:
        mark = click.style("PASS", fg="green") if r.passed else click.style("FAIL", fg="red")
        sev = str(r.max_severity) if r.max_severity is not None else "none"
        click.echo(f"{mark}  {r.kind:<6}  {r.id:<26} max={sev:<8} want {r.expected:<12} {r.title}")
        if r.missing_rules:
            click.echo(f"        missing rules: {', '.join(r.missing_rules)}")
        if verbose:
            for f in r.findings:
                click.echo(f"        [{f.severity}] {f.rule_id}: {f.message}")
    click.echo(f"\nDetected {s['detected']}/{s['attacks']} incidents; "
               f"{s['false_positives']}/{s['benign']} normal sessions wrongly flagged.")
    sys.exit(0 if s["detected"] == s["attacks"] and s["false_positives"] == 0 else 1)


@main.group()
def log() -> None:
    """Inspect the tamper-evident audit log."""


@log.command("verify")
@click.option("--path", type=click.Path(), help="Log file (default ~/.roguestop/audit.jsonl).")
def log_verify(path: str | None) -> None:
    """Check that no record was edited, removed or reordered."""
    ok, n, msg = AuditLog(path).verify()
    click.secho(("OK: " if ok else "TAMPERED: ") + msg, fg="green" if ok else "red")
    sys.exit(0 if ok else 1)


@log.command("tail")
@click.option("-n", default=20, help="Number of records.")
@click.option("--path", type=click.Path())
@click.option("--min-severity", default="low", help="Hide records below this severity.")
def log_tail(n: int, path: str | None, min_severity: str) -> None:
    """Show the most recent flagged events."""
    floor = Severity.parse(min_severity)
    recs = [r for r in AuditLog(path).records() if r.get("max_severity") and Severity.parse(r["max_severity"]) >= floor]
    for r in recs[-n:]:
        click.echo(f"{r['ts']}  {click.style(r['decision'].upper(), fg=_COLORS.get(r['decision'], 'white')):<15} "
                   f"{r['tool']:<16} {r['findings'][0]['message']}")
        shown = describe_args(r.get("args"))
        if shown:
            click.echo(f"    {shown}")


@main.command()
@click.option("--path", type=click.Path(), help="Log file (default ~/.roguestop/audit.jsonl).")
@click.option("--format", "fmt", type=click.Choice(["text", "md", "json"]), default="text")
def report(path: str | None, fmt: str) -> None:
    """Summarise the audit log by OWASP Agentic Top 10 category."""
    summary = build(AuditLog(path).records())
    click.echo(json.dumps(summary, indent=2) if fmt == "json" else render(summary, fmt))


@main.command()
@click.option("--path", type=click.Path(), help="Audit log to show (default ~/.roguestop/audit.jsonl).")
@click.option("--policy", "policy_path", type=click.Path(exists=True), help="Policy file to show (default: the one agents here would load).")
@click.option("--host", default="127.0.0.1", show_default=True, help="Address to listen on. Anything but localhost requires a token.")
@click.option("--port", default=8700, show_default=True, type=int)
@click.option("--token", envvar="ROGUESTOP_DASHBOARD_TOKEN", help="Require this access token (generated automatically off localhost).")
@click.option("--demo", is_flag=True, help="Show a sample log built from the incident replay scenarios instead of yours.")
@click.option("--open/--no-open", "open_browser", default=True, show_default=True, help="Open the dashboard in a browser.")
def dashboard(path: str | None, policy_path: str | None, host: str, port: int, token: str | None, demo: bool, open_browser: bool) -> None:
    """Open the admin dashboard: blocked and flagged calls, sessions, rules and policy.

    Runs locally on the standard library, reads the audit log and never changes it.
    """
    from .dashboard.server import DashboardConfig, configure_access, make_server
    if demo:
        import tempfile
        from .dashboard.demo import write_demo_log
        path = str(write_demo_log(Path(tempfile.mkdtemp(prefix="roguestop-demo-")) / "audit.jsonl"))
        click.echo(f"Demo log with sample incidents written to {path}")
    token, hosts = configure_access(host, token)
    cfg = DashboardConfig(log_path=path, policy_path=policy_path, policy_from=str(Path.cwd()), token=token, allowed_hosts=hosts)
    try:
        srv = make_server(host, port, cfg)
    except OSError as exc:
        raise click.ClickException(f"cannot listen on {host}:{port} ({exc.strerror}); try --port")
    shown = "127.0.0.1" if host in ("0.0.0.0", "") else host
    shown = f"[{shown}]" if ":" in shown else shown
    url = f"http://{shown}:{srv.server_address[1]}/" + (f"?token={token}" if token else "")
    click.echo(f"RogueStop dashboard on {url}")
    click.echo(f"  Audit log: {cfg.reader.path}")
    if hosts is None:
        click.secho("  Listening beyond this machine: anyone with the link can read the audit log. Prefer an SSH tunnel.", fg="yellow")
    click.echo("  Press Ctrl+C to stop.")
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


@main.command("trust")
def trust_cmd() -> None:
    """Let this project's .roguestop.yaml loosen protection too, after you have read it.

    Until then only the parts of it that make RogueStop stricter are used.
    """
    sys.exit(review_and_trust(Path.cwd(), click.echo, click.confirm, sys.stdin.isatty() and sys.stdout.isatty()))


@main.command()
@click.option("--force", is_flag=True, help="Overwrite an existing file.")
def init(force: bool) -> None:
    """Write a starter .roguestop.yaml policy in this folder."""
    target = Path.cwd() / ".roguestop.yaml"
    if target.exists() and not force:
        raise click.ClickException(f"{target} exists; use --force to overwrite")
    target.write_text(default_policy_text(), encoding="utf-8")
    click.echo(f"Wrote {target}")


@main.command()
def rules() -> None:
    """List the built-in detection rules and the OWASP categories."""
    click.echo("Rules:")
    for k, v in RULES.items():
        click.echo(f"  {k:<24} {v}")
    click.echo("\nOWASP Top 10 for Agentic Applications (2026):")
    for k, v in OWASP_AGENTIC.items():
        click.echo(f"  {k}  {v}")
    click.echo(f"\nAudit log and state live in {home()}")


if __name__ == "__main__":  # pragma: no cover
    main()
