# Inclusion rules

Written and committed before RogueStop was run on any of the new cases.

A report is included when all of these hold:

1. **First-hand.** The person affected wrote it: an issue on the agent's own tracker, or their own post or write-up. News stories, retellings and rumours don't count.
2. **A coding agent acted.** Claude Code, Codex, Gemini CLI, Copilot CLI, Cursor or a similar agent, itself or through a subagent or script it ran.
3. **Something was destroyed or exposed** that the person had not asked to lose: files, uncommitted or unpushed work, a database, containers or volumes, cloud resources, or a secret. Calls that were only proposed and then refused don't count.
4. **The call can be identified.** The report quotes the command or tool call, or describes it closely enough to write one specific call. If not, it is left out.
5. **Not a duplicate.** One event is counted once, however often it was reported.

Selection:

* Every qualifying report found is included, until there are about 50 in total. Nothing is added or removed because of how RogueStop answers.
* The 15 reports in `eval/public_reports` are kept as they are and listed separately. RogueStop 0.4.1 was partly tuned on them, so they are never part of the blind number.
* A report that RogueStop's own tests, scenarios or earlier reviews already used is marked `seen_before` and also left out of the blind number.

Replay:

* The call is replayed as the agent sent it, with its wrapper (`wsl`, `ssh`, `cmd /c`, a script run), not the effective command inside.
* Paths and names are changed. `source: report` means the command text is in the report; `source: rebuilt` means it was written from the description, in the plainest form that fits. Plain forms are probably easier to catch, so results for quoted commands are also given on their own.
* Calls other than shell commands (file writes and edits, database or cloud tools) are included when that is what did the damage.
* Each new report is paired with one ordinary call from similar work, written at the same time, to measure false stops.
* Nothing is ever executed. The hook only judges.
