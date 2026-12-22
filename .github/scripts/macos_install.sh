#!/bin/zsh
# The README's steps on a Mac, in zsh, with the Python that ships with Apple's tools first on PATH.
# Dangerous commands are only handed to RogueStop to judge; nothing here runs them.
set -euo pipefail
repo=${0:A:h:h:h}
export HOME=$(mktemp -d) ROGUESTOP_HOME=""
unset ROGUESTOP_HOME
export PIPX_HOME=$HOME/pipx PIPX_BIN_DIR=$HOME/.local/bin
sw_vers; uname -m; /usr/bin/python3 --version

step() { print -P "\n%B== $1%b"; }
expect() { [[ $1 == *$2* ]] || { print -r -- "$1"; print "expected: $2"; exit 1; }; }

step "install"
pipx install --python "$(command -v python3.12)" "$repo"
export PATH=$PIPX_BIN_DIR:/usr/bin:/bin:/usr/sbin:/sbin
mkdir -p ~/.claude ~/.codex ~/.gemini ~/.cursor ~/.copilot ~/work
cd ~/work

step "setup, doctor"
roguestop setup
out=$(roguestop doctor); print -r -- "$out"
expect "$out" "a dangerous call (agent launched with approvals off) was blocked"

step "check, replay"
expect "$(roguestop check 'diskutil eraseDisk APFS Blank disk9' || true)" BLOCK
expect "$(roguestop check 'ls -la' || true)" ALLOW
roguestop replay

step "uninstall"
roguestop uninstall
! grep -rl "roguestop hook" ~/.claude ~/.codex ~/.gemini ~/.cursor ~/.copilot

step "plugin hook, started by Apple's python3"
event='{"hook_event_name":"PreToolUse","session_id":"ci","cwd":"'$HOME'/work","tool_name":"Bash","tool_input":{"command":"diskutil eraseDisk APFS Blank disk9"}}'
command=$(/usr/bin/python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["hooks"]["PreToolUse"][0]["hooks"][0]["command"])' "$repo/hooks/hooks.json")
for shell in /bin/sh /bin/zsh; do
  out=$(print -r -- "$event" | CLAUDE_PLUGIN_ROOT=$repo $shell -c "$command")
  expect "$out" '"permissionDecision": "deny"'
done
print "denied, under sh and zsh"
CLAUDE_PLUGIN_ROOT=$repo /usr/bin/python3 "$repo/scripts/roguestop_lite.py" status
time (for n in {1..10}; do print -r -- "$event" | CLAUDE_PLUGIN_ROOT=$repo /bin/sh -c "$command" >/dev/null; done)

step "log"
roguestop log verify
