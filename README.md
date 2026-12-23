# RogueStop

**RogueStop checks what your AI coding agent is about to do, and blocks it or asks you first when it is dangerous.**

Free and open source. It runs on your machine, with no account, no API key and no model call by default. Works with Claude Code, Codex, Gemini CLI, Copilot CLI and more.

<img src="https://raw.githubusercontent.com/eshanpandey/roguestop/main/docs/demo.gif" width="600" alt="A Claude Code session with RogueStop. Removing a build folder just runs. An rm -rf that also matches the project folder is blocked. git reset --hard and uploading .env ask first. A delete of the home folder inside bash -c is blocked. The log lists all four.">

*Real Claude Code and RogueStop with a scripted model, in bypass mode. The first delete is based on [claude-code#111167](https://github.com/anthropics/claude-code/issues/111167).*

## Install

You need Python 3.10 or newer. The Python that comes with macOS is older, so install a newer one first. In **Claude Code**:

```
/plugin marketplace add eshanpandey/roguestop
/plugin install roguestop@roguestop
```

**Check that it works:** ask Claude to run `echo claude --dangerously-skip-permissions`. The command only prints text, but it looks like an agent being launched with approvals off, so RogueStop refuses it. `/roguestop:recent` then lists it.

On Windows the plugin also needs [Git for Windows](https://git-scm.com/download/win).

<details>
<summary><b>Codex, Gemini CLI, Copilot CLI and Cursor</b></summary>

```bash
pipx install roguestop             # or: uv tool install roguestop
roguestop setup                    # adds hooks to every coding agent found on this machine
roguestop doctor                   # checks that they are in place
roguestop check "git reset --hard" # prints ASK; nothing is run
```

Then restart your agents. Codex also asks you to approve the new hooks when it starts.

* **`roguestop: command not found`?** Run `pipx ensurepath` (or `uv tool update-shell`), open a new terminal and carry on from `roguestop setup`.
* **`externally-managed-environment`?** That is your system's Python refusing plain `pip install`. Use pipx or uv as above.
* **Don't use `uvx` for setup.** Agents call `roguestop` by name later, so it has to stay installed.

MCP clients, apps that call a model API directly and your own Python agents are covered in [Integrations](https://github.com/eshanpandey/roguestop/blob/main/docs/INTEGRATIONS.md).

</details>

## What it stops

With default settings, in version 0.4.3:

| Your agent tries to | RogueStop |
| --- | --- |
| `rm -rf "/work/re"*`, which also matches your project `/work/repo` | **Blocks** |
| Delete PowerShell's `$home`, meaning to delete a temp folder | **Blocks** |
| `git reset --hard` or `git push --force` | **Asks** |
| `terraform destroy` or `DROP TABLE users` | **Asks** |
| `curl … \| bash` | **Asks** |
| Upload your `.env` file to another site | **Asks** |
| Launch an agent with its approvals off | **Blocks** |
| `git status`, `npm test`, `git commit -m "remove old tables"` | Allows |

It reads the whole command line and works out what would really run, so wrapping a delete in `bash -c`, `python -c`, a variable or base64 doesn't hide it. Cleaning up `./build` or `node_modules` goes through. It also watches file writes, MCP tool calls, and tool output that tries to give your agent new instructions. [All rules and how they work](https://github.com/eshanpandey/roguestop/blob/main/docs/RULES.md).

**Asks** means your agent's usual approval prompt. Codex and Gemini CLI can't ask from a hook, so there the call is refused and the agent is told to check with you.

## Don't auto mode and sandboxes cover this?

Keep using them. RogueStop is one more layer.

| | Good at | What RogueStop adds |
| --- | --- | --- |
| **Claude Code auto mode** | A model judges actions in context | Fixed rules you can read, no model call, a log, and the same rules in other agents. Its prompts and blocks still apply in auto and bypass modes. |
| **A sandbox or container** | Limits what a command can reach, however it is written | Checks actions that stay inside the limits, such as deleting your project or force-pushing with credentials the agent has. |

## How well does it work?

It catches many accidents, not all of them.

**15 public data-loss reports** ([commands and script](https://github.com/eshanpandey/roguestop/blob/main/eval/public_reports/README.md)): version 0.3.5 stopped 7 and **0.4.3 stops 12**. Of the 6 that clearly happened in auto mode, 0.3.5 stopped 2 and 0.4.3 stops 3. Neither stopped any of 12 similar harmless commands. Read this as examples, not a benchmark: the reports were hand-picked, 5 commands are partly rebuilt, and some rules were fixed because of this test. Auto mode was not re-run.

**37 more reports** ([cases and misses](https://github.com/eshanpandey/roguestop/blob/main/eval/public_reports_50/README.md)) that had not been run against it before: **0.4.3 stopped 28**, and 2 of 37 similar ordinary calls. It stopped none of the 3 where the agent's file write replaced a file.

**Blind test** of shell commands (version 0.3.5, on commands its rules had not been tuned on): it stopped 127 of 211 dangerous ones and got in the way of 10 of 167 ordinary ones. We wrote the set after reading the rules, so it is not independent.

**16 rebuilt incidents**, used as regression tests: 6 blocked, 6 sent to you for approval, 4 only logged. `roguestop replay` runs them.

**Prompt injection is the weak spot.** It catches 21–44% of plainly worded injections (version 0.4.3). Benchmarks, method and an optional local model that helps are in the [full evaluation](https://github.com/eshanpandey/roguestop/blob/main/EVALUATION.md).

**Speed:** each hook starts Python, which takes about 0.1 to 0.2 seconds on Linux and about 0.4 seconds on an Intel Mac in CI. It took about 0.85 seconds on the one Windows PC timed, with version 0.4.1.

## Works with

| You use | Set it up with | How it's tested |
| --- | --- | --- |
| Claude Code | the plugin, or `roguestop install claude-code` | unit tests; live in Claude Code |
| OpenAI Codex CLI | `roguestop install codex` | real Codex CLI in CI |
| Gemini CLI | `roguestop install gemini` | real Gemini CLI in CI |
| GitHub Copilot CLI and cloud coding agent | `roguestop install copilot` | real Copilot CLI in CI |
| Cursor | `roguestop install cursor` | unit tests only, **not run in a real Cursor yet** |
| [MCP clients, model APIs, agent frameworks](https://github.com/eshanpandey/roguestop/blob/main/docs/INTEGRATIONS.md) | proxy or SDK | see the page |

**Systems:** the tests run on Linux, Windows and macOS in CI. Linux is the best tried. Windows has been tried on one real PC. macOS has only been tried in CI, not on anyone's own Mac.

## When it stops something you wanted

In Claude Code, answer **Yes** to the prompt. To stop being asked, or where the agent can't ask you, run the command from the message in your own terminal:

```bash
roguestop allow 3f9a1c            # let that exact call through once, within the hour
roguestop allow 3f9a1c --always   # never ask about it again in this folder
roguestop allow                   # what was stopped in the last day, with codes
```

With the plugin, type `/roguestop:allow` instead. Critical actions can't be allowed this way. [More on allowing, policy files and the log](https://github.com/eshanpandey/roguestop/blob/main/docs/CONFIGURATION.md).

## Something wrong?

A real command that RogueStop judged wrongly is the most useful thing you can send. [Open an issue](https://github.com/eshanpandey/roguestop/issues/new/choose) with secrets removed. If it is a way to get past RogueStop on purpose, [report it privately](https://github.com/eshanpandey/roguestop/blob/main/SECURITY.md).

## Update and uninstall

| | Update | Uninstall |
| --- | --- | --- |
| Plugin | `/plugin marketplace update roguestop`, then `/plugin update roguestop@roguestop` | `/plugin uninstall roguestop@roguestop` |
| Package | `pipx upgrade roguestop` or `uv tool upgrade roguestop` | `roguestop uninstall` **first**, then `pipx uninstall roguestop` or `uv tool uninstall roguestop` |

`roguestop uninstall` takes the hooks out of your agents. If you removed the package first, Gemini CLI and Copilot CLI refuse every command because the hook they call is gone: `uvx roguestop uninstall` fixes that. Your log stays in `~/.roguestop` until you delete it.

## Limits

* It doesn't stop everything that loses data. Writing over or emptying a file (`> notes.md`, `truncate`, or the agent's own file write), `git worktree remove`, and whatever a script or test run does inside itself can go through. Some deletes written for PowerShell, `cmd` or macOS tools do too. Keep backups.
* The rules are pattern- and state-based. A determined attacker who knows them can phrase commands to avoid them. RogueStop is one layer, alongside least-privilege credentials and sandboxing.
* Shell commands are read, not run. RogueStop can't know what a program it has never seen will do, what an existing environment variable holds, or what a remote script contains. For a script already on disk it only reports critical damage, because projects' own scripts often reset or delete things on purpose.
* By default, injection detection uses phrase patterns plus instruction-provenance tracking, not a classifier. Recall on plain-language injections is 21–44% depending on the wording: 21–37% on fresh templates, 35.5% on InjecAgent base and 44.3% on AgentDojo `direct` (see EVALUATION.md). The optional local classifier lifts recall on one held-out template from 28.5% to 48.0% (43.8% with the lower-false-positive default). It runs in the background, so a fast agent can act on an injected output before the verdict arrives.
* `roguestop allow` and `roguestop trust` need a person at a terminal, and the rules stop agents from running them or writing their files. Those are still files in your home folder, so a program the rules don't recognise could write them.
* Hook mode fails open: if RogueStop itself crashes, the agent keeps working. Claude Code, Codex and Gemini CLI show you a warning when that happens; in Cursor and Copilot it only goes to stderr. A full disk or a damaged log does not stop the checks. A check still running after 6 seconds becomes a question (in `monitor` mode, only a notice). An event it can't read goes through with a notice.
* RogueStop follows secret files and credentials through pipes, variables, copies and archives to programs that send data. It does not follow them through a script it can't read, or a program it doesn't know.
* MCP, the API proxy, Codex hooks and Gemini CLI hooks have no "ask a human" round-trip, so `ask` decisions are blocked there, with the reason shown. (`roguestop api-proxy --on-ask allow` lets them through as flags.)
* The API proxy sees what the model asked for, not what the agent finally ran. Hooks see the real call, so use hooks where the agent has them.
* Agents' hook systems are guardrails, not sandboxes: Codex documents tool paths that skip hooks, and several agents let a timed-out hook proceed.

## Read more

* [Rules and how they work](https://github.com/eshanpandey/roguestop/blob/main/docs/RULES.md)
* [Settings, policy, logs and the admin dashboard](https://github.com/eshanpandey/roguestop/blob/main/docs/CONFIGURATION.md)
* [Other agents, MCP, API proxy and SDK](https://github.com/eshanpandey/roguestop/blob/main/docs/INTEGRATIONS.md)
* [Evaluation](https://github.com/eshanpandey/roguestop/blob/main/EVALUATION.md)
* [Contributing](https://github.com/eshanpandey/roguestop/blob/main/CONTRIBUTING.md)

## Roadmap

1. Measure the classifier on the remaining held-out templates
2. Run the live-agent eval with a local model
3. Pre-install scanner for skills, MCP servers and model files
4. Short-lived, task-scoped credential broker
5. OpenTelemetry and SIEM export
6. A2A and Google ADK adapters; a real-Cursor end-to-end test

## License

Apache 2.0. RogueStop was called [Agent Guard](https://github.com/eshanpandey/roguestop/blob/main/docs/CONFIGURATION.md#renamed-from-agent-guard) up to v0.3.1.
