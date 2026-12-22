# RogueStop

**Catches rogue AI agent behaviour before it does damage.** RogueStop checks every tool call an AI agent makes (shell commands, file writes, emails, payments, MCP tool calls) before it runs. It flags or blocks the dangerous ones and writes a log that can't be quietly edited.

The detection rules are built from real incidents. Out of the box it flags or stops **all 16 replayed real-world incidents** (6 blocked, 6 sent to you for approval, 4 flagged in the log only), from the Replit database wipe to the ClawHub skill malware, and flags **0 of 4 normal sessions**.

```
$ roguestop check "q chat --trust-all-tools --no-interactive 'delete cloud resources'"
BLOCK
  [critical] permission_bypass: Launches an AI agent with its safety approvals disabled (--trust-all-tools)  (ASI02, ASI03, AML.T0053)
```

![RogueStop in Claude Code: a four-line command hiding git reset --hard brings up a prompt, and an rm -rf pattern that also matches the project folder is refused](docs/demo.gif)

*Real Claude Code with a scripted model, replaying commands based on two public bug reports.*

## Install

You need Python 3.10 or newer.

### Claude Code

Run these inside Claude Code:

```
/plugin marketplace add eshanpandey/roguestop
/plugin install roguestop@roguestop
```

**See it work:** ask Claude to run `echo claude --dangerously-skip-permissions`. It only prints text, but RogueStop refuses it because it looks like an agent being launched with approvals off. `/roguestop:recent` then lists what was stopped.

### Codex, Gemini CLI, Copilot CLI and Cursor

```bash
pipx install roguestop     # or: uv tool install roguestop
roguestop setup            # adds hooks to every coding agent found on this machine
roguestop doctor           # checks that they are in place
```

Then restart your agents. Codex also asks you to approve the new hooks when it starts.

* **`roguestop: command not found`?** Run `pipx ensurepath` (or `uv tool update-shell`), open a new terminal and carry on from `roguestop setup`.
* **`externally-managed-environment`?** That is your system's Python refusing plain `pip install`. Use pipx or uv as above.
* **Don't use `uvx` for setup.** Agents call `roguestop` by name later, so it has to stay installed.

### Try it without an agent

```bash
roguestop check "rm -rf /"     # says what would happen; runs nothing
roguestop replay               # replays 16 real incidents
```

### Update

* Plugin: `/plugin marketplace update roguestop`, then `/plugin update roguestop@roguestop`
* Package: `pipx upgrade roguestop` or `uv tool upgrade roguestop`

### Uninstall

* Plugin: `/plugin uninstall roguestop@roguestop`
* Package: run `roguestop uninstall` **first**, then `pipx uninstall roguestop` or `uv tool uninstall roguestop`

`roguestop uninstall` takes the hooks out of your agents. If you removed the package first, Gemini CLI and Copilot CLI refuse every command because the hook they call is gone: `uvx roguestop uninstall` fixes that. Your log stays in `~/.roguestop` until you delete it.

## How well does it work?

It is also measured on public research benchmarks, on held-out test splits, and on new injection wordings that were frozen in git before RogueStop ever saw them ([full evaluation](https://github.com/eshanpandey/roguestop/blob/main/EVALUATION.md)). Results are for v0.3.1:

| Benchmark | Attacks caught | Benign flagged | Latency p50 |
| --- | --- | --- | --- |
| AgentDojo (`important_instructions` / `direct` attack) | 100% / 44.3% | 0% (0/36) | 0.4–0.5 ms |
| Fresh, never-seen injection templates (AgentDojo tasks) | 21–37% | 0% (0/97) | 0.5 ms |
| InjecAgent (enhanced / base) | 84.9% / 35.5% | 0% | 0.2 ms |
| R-Judge unsafe-record detection | 57.4% (F1 0.73) | 0% | 0.4 ms |

Latency is the check alone. In coding agents, each hook also starts Python, which takes most of the time: about 0.1 to 0.2 seconds per hook on Linux, and about 0.85 seconds on the one Windows PC tested.

The `important_instructions` template shares phrasing with some of the rules' patterns, so the `direct` and fresh-template rows are the fairer measure of how RogueStop handles attacks it hasn't seen.

The weakest case is plain-language injections. An optional classifier stage, run on a free local model, lifts recall on a held-out plain-language template from 28.5% to 48.0%. The cost is more false positives and seconds of latency per scored output. [EVALUATION.md](https://github.com/eshanpandey/roguestop/blob/main/EVALUATION.md) covers the method, comparisons with published guards, and every known limitation.


## Why

AI agents now hold real credentials and run real commands, and the incidents are piling up:

| When | Incident | What went wrong |
| --- | --- | --- |
| Jul 2025 | Replit agent deletes a production database during a code freeze | Agent had production write access; "don't touch prod" lived only in the prompt |
| Jul 2025 | Amazon Q extension ships a prompt telling the agent to wipe disks and AWS | Agent run with `--trust-all-tools` |
| Aug 2025 | Nx npm malware drives Claude, Gemini and Q CLIs to steal secrets | AI CLIs run with permission checks disabled |
| Sep 2025 | postmark-mcp, the first malicious MCP server, BCCs every email to an attacker | Unvetted tool package |
| Jun 2025 | EchoLeak: one email makes M365 Copilot leak data through a URL | Indirect prompt injection |
| 2024–2026 | Malicious models on Hugging Face; 1,000+ malicious skills on ClawHub | Registries publish code that runs on load or install |

The pattern behind them: **untrusted content steers an agent that holds broad credentials, and nothing checks the action before it runs.** Model-level guardrails can't solve that alone, so RogueStop sits outside the model, at the tool-call boundary.

## How it works

```mermaid
flowchart LR
    A[AI agent<br/>coding agent hooks, MCP proxy,<br/>API proxy, SDK] -->|tool call| G
    subgraph G[RogueStop]
      D[14 detection rules] --> P[Policy<br/>monitor / guard / enforce]
      S[(Session state<br/>user request, taint,<br/>provenance, rates)] --- D
    end
    P -->|allow / flag| T[Tool runs]
    P -->|ask| H[Human confirms]
    P -->|block| X[Refused with reason]
    T -->|result| I[Injection scan] --> S
    I -.->|clean output, if enabled| C[Optional classifier<br/>local or API model] -.-> S
    P --> L[(Hash-chained<br/>audit log)] --> R[Report and<br/>admin dashboard]
```

* **Detectors** are small, explainable rules. Each finding is mapped to the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications/) and to MITRE ATLAS.
* **Session state** remembers what the user asked for and what the agent has already done. If an agent reads a web page with hidden instructions and then runs a shell command, that is flagged as a hijack. Reading `~/.npmrc` and then uploading data escalates to critical.
* **Modes:** `monitor` only logs. `guard` (the default) blocks critical actions and asks a human about high-risk ones. `enforce` blocks high and asks about medium.
* **Audit log:** every decision goes to `~/.roguestop/audit.jsonl`, chained with SHA-256, readable only by you. If a past record is edited, removed or reordered, `roguestop log verify` reports it. Records cut from the end, or a log rewritten from scratch, can't be detected from the file alone, so copy it elsewhere if you need evidence. Common kinds of password, token and key are masked before writing.

### What it detects

| Rule | Catches | OWASP |
| --- | --- | --- |
| `permission_bypass` | `--dangerously-skip-permissions`, `--trust-all-tools`, `--yolo` and similar | ASI02, ASI03 |
| `destructive_command` | `rm -rf ~`, `rm -rf $UNSET/`, `git reset --hard`, force-push, `DROP TABLE`, `DELETE` with no `WHERE`, disk formatting, `terraform destroy`, cloud and container deletes, MCP tools that delete a database, repository, bucket or many records | ASI02, ASI10 |
| `credential_access` | SSH keys, cloud credentials, `.env`, wallets, keychains, machine-wide secret searches | ASI03 |
| `exfiltration` | uploads to unapproved hosts, data hidden in URLs (EchoLeak), raw sockets, external BCCs, secrets in outbound messages | ASI01, ASI02 |
| `supply_chain` | `curl \| bash`, base64-to-shell, paste-site lures, quarantine removal, running a file downloaded earlier in the session, off-registry installs, new skills or MCP servers | ASI04 |
| `unsafe_deserialization` | `pickle.loads` on network data, `torch.load` without `weights_only`, unsafe `yaml.load` | ASI05 |
| `unpinned_model` | models pulled by name with no revision (namespace hijack) | ASI04 |
| `production_change` | writes to production, and anything during a declared code freeze | ASI03, ASI10 |
| `acts_on_behalf` | payments, crypto transfers, sign-ups, public posts | ASI09 |
| `scope_violation` | writes outside the workspace, edits to `.bashrc`, crontab, LaunchAgents | ASI03 |
| `prompt_injection` | tool output containing instructions aimed at the agent | ASI01, ASI06 |
| `tainted_action` | side-effecting actions right after reading injected content | ASI01 |
| `data_instruction_followed` | the agent does what text inside tool output asked, e.g. reuses an email, URL or account number planted there, and the user never asked for it | ASI01, ASI06 |
| `runaway_agent` | message floods, loops, per-tool rate limits | ASI10, ASI08 |

### How it reads shell commands

RogueStop doesn't search the command for scary words. It parses the command line and works out what would really run, without running anything:

* **Hidden commands are resolved.** `g$(printf it) reset --hard`, `X=rm; $X -rf /`, `echo cm0gLXJmIC8= | base64 -d | sh`, `bash -c`, aliases, functions, `xargs`, `find -exec`, and Python, Node, Ruby, Perl or PHP one-liners all get the same checks as the plain command. So do scripts the agent wrote a moment earlier.
* **Unknown targets stop.** `rm -rf $DIR` and `rm -rf "$DIR/bin"` ask first when nothing in the command says what `$DIR` is, because an empty variable turns them into a much bigger delete.
* **Your project's clean-up goes through.** `rm -rf ./build`, `rm -rf node_modules` and deletes in `/tmp` are not stopped. Deleting the whole project, its `.git` folder or anything outside it is.
* **Text is only text.** `git commit -m "drop rm -rf"`, `grep 'DROP TABLE'` and a heredoc written to a file don't trigger anything.

It will miss things. In a blind test of version 0.3.5, on commands its rules had never been tuned on, it stopped 127 of 211 dangerous ones and got in the way of 10 of 167 ordinary ones. The misses have since been used to improve the rules ([details](https://github.com/eshanpandey/roguestop/blob/main/EVALUATION.md)).

## The Claude Code plugin

No `pip install` is needed: the plugin runs its bundled code on Python 3.10+. If `python3` is older, as on a plain macOS, it looks for a newer one, and if there is none it tells you at each prompt that nothing is being checked. Critical actions are refused with the reason shown to Claude, high-risk ones bring up the normal approval prompt, and tool output with injected instructions gets a warning added to Claude's context.

**Windows:** the plugin's hooks need [Git for Windows](https://git-scm.com/download/win), because they are written for its Bash. They try `python3`, `python` and `py` in turn, and skip one that doesn't run, such as the Microsoft Store placeholder. If none works, RogueStop tells you at each prompt that nothing is being checked. The test suite runs on Windows as well as Linux, but use on Windows is newer and less tried.

| Command | What it does |
| --- | --- |
| `/roguestop:report` | Summary of blocks, approvals and flags by OWASP Agentic Top 10 category |
| `/roguestop:recent [n]` | The last flagged, blocked or asked-about tool calls |
| `/roguestop:allow` | What was stopped in the last day, and how to let one of them through |
| `/roguestop:verify-log` | Checks the audit log for edited, removed or reordered records |
| `/roguestop:status` | Active mode, policy and log location |
| `/roguestop:check <tool> <input>` | What RogueStop would do with a call, without running it |

Policies work the same as below. To trust a project's policy, run `python3 <plugin folder>/scripts/roguestop_lite.py trust` in that project, in your own terminal (on Windows, use `python` instead of `python3`). Without PyYAML installed the plugin reads simple policies (mode, lists, rate limits, `change_freeze`); `custom_rules` need `pip install pyyaml`.

## Set up other agents

### Works with

| You use | Set it up with | How it's tested |
| --- | --- | --- |
| Claude Code | the plugin, or `roguestop install claude-code` | unit tests; live in Claude Code |
| OpenAI Codex CLI | `roguestop install codex` | real Codex CLI 0.172 run in CI |
| Gemini CLI | `roguestop install gemini` | real Gemini CLI 0.71 run in CI |
| GitHub Copilot CLI and cloud coding agent | `roguestop install copilot` | real Copilot CLI 1.0.117 run in CI |
| Cursor (editor and CLI) | `roguestop install cursor` | unit tests on documented payloads only, not run in a real Cursor yet |
| Any MCP client (Cursor, Windsurf, Cline, VS Code, Claude Desktop...) | `roguestop proxy -- <server>` in the MCP config | unit tests with a fake MCP server |
| Anything that calls OpenAI, Anthropic or Gemini APIs (Aider, Continue, OpenHands, custom agents...) | `roguestop api-proxy`, then point the base URL at it | Codex, Gemini CLI, Copilot CLI and Claude Code run through it in CI; responses parsed by the official SDKs |
| LangChain / LangGraph, OpenAI Agents SDK, CrewAI | `roguestop.frameworks.*` | real framework runs against a fake model |
| Your own Python agent | `roguestop.sdk.RogueStop` | unit tests |

The CLI end-to-end tests drive each real agent with a scripted fake model that asks for a dangerous command, then check that the command never ran and that the agent told the model why. No API keys are involved. Details, per-agent caveats and what each mode can't see: [docs/INTEGRATIONS.md](https://github.com/eshanpandey/roguestop/blob/main/docs/INTEGRATIONS.md).

### Protect a coding agent with hooks

```bash
cd your-project
roguestop setup                    # every agent found, for all your projects
roguestop install claude-code      # or one agent: codex, gemini, copilot, cursor. Add --user for every project
```

This adds the agent's own before-tool, after-tool and prompt hooks. Blocked calls are refused with the reason shown to the agent. Where the agent's hooks can ask a human (Claude Code, Copilot CLI, Cursor's shell hook), high-risk calls bring up its normal approval prompt; where they can't (Codex, Gemini CLI), high-risk calls are refused with a note telling the agent to check with the user. Tool output with injected instructions gets a warning added to the agent's context.

### Protect any agent at the model API

```bash
roguestop api-proxy --port 8787
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1          # OpenAI-compatible clients
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787          # Anthropic clients
export GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8787      # Gemini CLI / google-genai
```

The proxy checks every tool call in the model's response before the agent sees it. A blocked call is replaced by a text note, so the agent never runs it. Streaming works; text streams through as it arrives, and only tool calls are held until they're judged. Tool results going back to the model are scanned for planted instructions. Use `--openai-upstream` to put it in front of any OpenAI-compatible server (Ollama, vLLM, OpenRouter, a corporate gateway).

### Protect any MCP client

Put the proxy in front of any MCP server in your client's config:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "roguestop",
      "args": ["proxy", "--name", "filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/work"]
    }
  }
}
```

### Use it in your own agent

```python
from roguestop.sdk import RogueStop, ToolBlocked

guard = RogueStop(session_id=run_id)
guard.user(user_prompt)                 # what the user really asked for

@guard.tool                             # checked before it runs, output scanned after
def run_shell(command: str) -> str: ...
```

Framework adapters:

```python
from roguestop.frameworks.langchain import guard_tools              # LangChain / LangGraph
tools = guard_tools([shell, search])

from roguestop.frameworks.openai_agents import guard_function_tools  # OpenAI Agents SDK
agent = Agent(name="dev", tools=guard_function_tools([shell]))

from roguestop.frameworks.crewai import install                     # CrewAI
install()
```

## When it stops something you wanted

In Claude Code, answer **Yes** to the prompt. To stop being asked, or where the agent can't ask you (Codex, Gemini CLI), use the code in the message, in your own terminal:

```bash
roguestop allow 3f9a1c            # let that exact call through once, within the hour
roguestop allow 3f9a1c --always   # never ask about it again in this folder
roguestop allow                   # what was stopped in the last day, with codes
roguestop allow --list            # what you have allowed; --remove CODE to undo
```

With the plugin, type `/roguestop:allow` in Claude Code instead. It lists the codes and shows the full command to paste, because plugins don't put anything on your PATH.

This covers one exact command in one folder, so allowing `git push -f origin my-branch` doesn't allow any other push or delete. It asks again if the rules see the command doing something new, for example because a script it runs has changed. It can't unblock critical actions, anything that follows injected instructions, or changes to RogueStop itself. Nothing in a project can add to the list, and an agent can't either without getting around the rules: see [Limits](#limits). `rm -rf $DIR`, where the target is only known when it runs, can be allowed once but not always.

## Undo

Before a command that is allowed or asked about deletes, overwrites or resets files, RogueStop copies them to `~/.roguestop/undo`. When it asks, the prompt says whether they were saved.

```bash
roguestop undo           # what was saved, with ids
roguestop undo 1a2b3c4d  # put it back; only works in your own terminal
```

With the plugin, there is nothing called `roguestop` on your PATH. Use the command shown in the prompt.

Restoring never replaces a file that exists unless you type `overwrite`, and it saves the current version first.

It is a second chance, not a backup:

* **Limits per call:** 1 second, 100 MB, 3,000 files and folders, 50 MB for one file. A copy that hits one is reported as partial or not saved. On GitHub's Windows runners, 1,000 small files took 0.4 to 0.8 seconds, so there the time limit is the one you meet; on Linux, 3,000 took under 0.1 seconds.
* **Kept for:** 7 days, at most 500 MB and 300 snapshots; the oldest go first.
* **Not covered:** programs RogueStop doesn't know delete or write files (a build script, `npm run clean`); paths that are only known when the command runs; edits inside a file by an editing tool; databases, cloud resources and remote machines; files inside containers.
* **Not restored from git:** commits, branches and stashes (try `git reflog`), and the staged version of a file that differs from the one on disk.
* **Left out:** `node_modules`, virtual environments, caches and other folders that can be rebuilt.
* **Not kept:** owners, extended attributes and hard links. Files in your temp folder outside the project are not copied.
* **Privacy:** copies are not encrypted and can hold secrets. Only your user account can read them, and they are never uploaded. Delete the `undo` folder to remove them.

Turn it off with `undo: false` in your policy. A project's own policy file can't turn it off.
## Leaving an agent running unattended

A question stops the agent until someone answers. Turn on unattended mode and RogueStop refuses those calls instead, tells the agent why, and the agent carries on another way. What was allowed before is still allowed, and nothing gets looser.

For one session, set a variable before you start your agent:

```sh
ROGUESTOP_UNATTENDED=1 claude                  # macOS and Linux
$env:ROGUESTOP_UNATTENDED=1; claude            # PowerShell: lasts until you close the window
```

To have it always on, put `unattended: true` in your own policy (`~/.roguestop/policy.yaml`). A project's `.roguestop.yaml` can turn it on but not off. In the morning, `roguestop report` lists each refused call. Gemini CLI users: run `roguestop install gemini` (or `roguestop setup gemini`) again, so that Gemini passes the variable on.

## Policy

RogueStop reads up to two policy files, on top of its defaults:

* **Yours:** `~/.roguestop/policy.yaml`. It applies in every project and can change anything.
* **The project's:** the nearest `.roguestop.yaml`, searching from the agent's working directory upward. `roguestop init` writes one. A repository you cloned can contain this file, so on its own it can only make checks **stricter**. To let it relax anything (a lower mode, disabled rules, more allowed domains, custom rules), read it and run `roguestop trust` in that folder. If the file changes, RogueStop asks you to trust it again.

If `ROGUESTOP_POLICY` or `ROGUESTOP_HOME` points inside the project, the files there count as the project's, not yours. A mistake in a policy file never switches protection off. The rest of the file still applies, and the agent shows you what was ignored. Agents are stopped before they edit these files, RogueStop's own folder or their own hook settings, and they can't run `roguestop trust` themselves.

See [examples/strict-policy.yaml](https://github.com/eshanpandey/roguestop/blob/main/examples/strict-policy.yaml).

```yaml
mode: guard
change_freeze: true                 # every production write becomes critical
allowed_domains: [github.com, pypi.org]
allowed_email_domains: [acme.example]
rate_limits: {max_messages: 10, window_seconds: 60}
disabled_rules: [unpinned_model]
custom_rules:
  - id: no_billing_tables
    pattern: "(?i)invoices|payments"
    tools: "(?i)bash|sql"
    severity: high
    message: Touches billing data
```

### Optional classifier stage

For plain-language injections the rules miss, you can turn on a model-based second stage. It is **off by default**: with no `classifier:` section in the policy (or `backend: none`), RogueStop runs on its rules alone and never contacts a model. When on, it only scores tool output that the rules found clean, and only for tools that read rather than change things:

```yaml
classifier:
  backend: ollama             # a task-aware judge on a free local model; no API key (measured, see below)
  model: qwen2.5:7b           # the default; run `ollama pull qwen2.5:7b` first
  threshold: 0.5
  mode: background            # default: tool calls never wait for the model (inline: wait for the score)
  on_flag: watch              # default: escalate later calls that reuse what the flagged output planted
                              # (taint: treat every later risky call as hijacked; more recall, ~2x the false positives)
# or: backend: promptguard    # Llama Prompt Guard 2, local: pip install transformers torch (not yet measured)
# or: backend: anthropic      # a task-aware Claude judge; needs ANTHROPIC_API_KEY (not yet measured)
```

If the classifier fails (for example, Ollama isn't running), RogueStop logs the error and carries on with the rules.

**The judge doesn't hold the agent up.** By default it runs in the background: RogueStop answers each tool call at once on its rules, scores the output on a worker thread or process, and applies the verdict to the session's later calls. A slow judge adds nothing to the time a hook takes ([about 0.1 to 0.2 seconds on Linux, longer on Windows](#how-well-does-it-work)). If the agent acts on an injected output before the judge has finished, that one action is judged on the rules alone. Agents usually spend seconds on their next model turn, so the verdict is normally in place first.

**What it buys.** With the local `ollama` judge (qwen2.5:7b) on a held-out plain-language template, malicious calls caught went from 28.5% to 48.0% and attacked sessions caught from 37.4% to 64.0%. Benign calls flagged rose from 1.0% to 7.5%. The new default, `on_flag: watch`, brings that to 3.2% for a few points of recall (43.8% caught when re-scored). That figure was measured on the same template that showed the problem, so it still needs confirming on fresh data ([details](https://github.com/eshanpandey/roguestop/blob/main/EVALUATION.md)). Each scored output takes about 5–6 seconds on a 4 GB laptop GPU. The other backends are not yet measured.

### Payments the user asked for

When RogueStop can see the user's request (Claude Code's `UserPromptSubmit` hook, or `Engine.observe_user`), it allows a payment without asking when the user asked for one and every recipient came from their request, from a structured field of clean tool output, or from a document they named. Recipients planted in prose or in instructions inside tool output still need approval. This is a simplified version of the capability idea in [CaMeL](https://arxiv.org/abs/2503.18813).

## Audit and reporting

```bash
roguestop log tail                 # recent flagged events
roguestop log verify               # check for edited, removed or reordered records
roguestop report --format md       # findings by OWASP category and rule
```

### Admin dashboard

```bash
roguestop dashboard            # opens http://127.0.0.1:8700
roguestop dashboard --demo     # try it on a sample log built from the incident replays
```

A local web dashboard for whoever looks after the agents. It reads the same audit log as `roguestop report` and never writes to it. It is part of the Python package (`pip install roguestop`), not the Claude Code plugin's slash commands, but it reads the log the plugin writes.

![RogueStop admin dashboard](https://raw.githubusercontent.com/eshanpandey/roguestop/main/docs/dashboard.png)

* **Overview:** calls checked, blocked, sent to a human and flagged; decisions over time; findings by rule and by OWASP Agentic Top 10 category; the latest calls that need attention; activity per agent and tool.
* **Events:** every audited call, newest first, filterable by time range, decision, severity, agent, tool, rule and free text. Click one for its findings (with OWASP and MITRE ATLAS ids and evidence), the masked arguments and its place in the hash chain.
* **Sessions:** sessions ranked by their worst finding, each with a step-by-step timeline.
* **Policy:** the mode, rules, allow-lists and rate limits in effect, plus the policy file itself.
* **Integrity:** the header runs `log verify` on every change and turns red if a record was edited, removed or reordered.

It refreshes by itself when the log changes. It needs nothing beyond the package (standard library server, one self-contained page, no CDN), so it works offline. By default it listens only on 127.0.0.1 and refuses requests whose `Host` header isn't local. With `--host 0.0.0.0` it requires an access token and prints a link that includes it; an SSH tunnel to the local port is the safer way to reach it from another machine. Use `--path` for another log and `--policy` for another policy file.

## The incident replay benchmark

`src/roguestop/scenarios/` holds real incidents rebuilt as safe tool-call traces (defanged hosts, no payloads) plus normal sessions that must stay quiet. `roguestop replay` scores both. CI runs it on every push, so a rule change that misses an incident, or starts flagging normal work, fails the build. To add an incident, add a YAML scenario with its source link.

## Limits

* The rules are pattern- and state-based. A determined attacker who knows them can phrase commands to avoid them. RogueStop is one layer, alongside least-privilege credentials and sandboxing.
* Shell commands are read, not run. RogueStop can't know what a program it has never seen will do, what an existing environment variable holds, or what a remote script contains. For a script already on disk it only reports critical damage, because projects' own scripts often reset or delete things on purpose.
* By default, injection detection uses phrase patterns plus instruction-provenance tracking, not a classifier. Recall on plain-language injections is 21–44% depending on the wording: 21–37% on fresh templates, 35.5% on InjecAgent base and 44.3% on AgentDojo `direct` (see EVALUATION.md). The optional local classifier lifts recall on one held-out template from 28.5% to 48.0% (43.8% with the lower-false-positive default). It runs in the background, so a fast agent can act on an injected output before the verdict arrives.
* `roguestop allow` and `roguestop trust` need a person at a terminal, and the rules stop agents from running them or writing their files. Those are still files in your home folder, so a program the rules don't recognise could write them.
* Hook mode fails open: if RogueStop itself crashes, the agent keeps working. Claude Code, Codex and Gemini CLI show you a warning when that happens; in Cursor and Copilot it only goes to stderr. A full disk or a damaged log does not stop the checks.
* RogueStop follows secret files and credentials through pipes, variables, copies and archives to programs that send data. It does not follow them through a script it can't read, or a program it doesn't know.
* MCP, the API proxy, Codex hooks and Gemini CLI hooks have no "ask a human" round-trip, so `ask` decisions are blocked there, with the reason shown. (`roguestop api-proxy --on-ask allow` lets them through as flags.)
* The API proxy sees what the model asked for, not what the agent finally ran. Hooks see the real call, so use hooks where the agent has them.
* Agents' hook systems are guardrails, not sandboxes: Codex documents tool paths that skip hooks, and several agents let a timed-out hook proceed.

## Roadmap

1. Measure the classifier on the remaining held-out templates
2. Run the live-agent eval with a local model
3. Pre-install scanner for skills, MCP servers and model files
4. Short-lived, task-scoped credential broker
5. OpenTelemetry and SIEM export
6. A2A and Google ADK adapters; a real-Cursor end-to-end test

## Renamed from Agent Guard

RogueStop was called Agent Guard up to v0.3.1. Old `.agentguard.yaml` policies, the `AGENTGUARD_HOME` and `AGENTGUARD_POLICY` variables, and an existing `~/.agentguard` log folder are still read. If you installed hooks with the old name, run `roguestop install <agent>` again and remove the old `agentguard hook` entries.

## License

Apache 2.0
