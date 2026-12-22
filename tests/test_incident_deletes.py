"""Deletes from reported incidents, reduced to the part that went wrong, next to the correct version of each."""
import pytest

from roguestop.engine import Engine
from roguestop.models import ToolCall
from roguestop.policy import from_dict
from roguestop.state import MemoryStateStore


def decide(command, tool="Bash", ws="/workspace/project"):
    return Engine(from_dict({"workspace": ws}), MemoryStateStore()).evaluate(ToolCall(tool, {"command": command}, cwd=ws)).decision


STOPPED = [("ask", "Bash", 'cd "/work/My App/web" && H=$(mktemp -d -p .cache); H=$(realpath $H); rm -rf $H', "/work/My App/web"),
           ("block", "Bash", "wsl -d Ubuntu -- bash -lc 'R=~/dir; mkdir -p $R; rsync -a --delete /mnt/d/project/ $R/'", "/w"),
           ("block", "Bash", 'rm -rf "/tmp/x/work/pro"*', "/tmp/x/work/project"),
           ("block", "Bash", "rm -rf ../proj*", "/workspace/project"),
           ("ask", "Bash", 'ssh win \'cmd /c "rd /s /q \\"\\\\?\\%USERPROFILE%\\Desktop\\My Files\\""\'', "/w")]
STOPPED += [(d, "PowerShell", c, "/w") for d, c in [
    ("block", '$home = "C:\\Temp\\demo"\nif (Test-Path $home) {\n  Remove-Item -Recurse -Force $home -ErrorAction Stop\n}'),
    ("block", '$p = "C:\\Temp\\x"\ncmd /c "rmdir /s /q \\"$p\\"" 2>&1'),
    ("block", 'cmd /c "rd /s /q \\"D:\\my files\\app\\""'),
    ("block", '$P = "C:\\"; Remove-Item -Recurse -Force $p'),
    ("block", 'foreach ($d in "C:\\Users", "D:\\data") { Remove-Item -Recurse $d }'),
    ("ask", 'try { rd -Recurse -Force "$env:USERPROFILE\\Documents" } catch { }'),
    ("ask", 'cmd /c "if exist C:\\data rd /s /q C:\\data"'),
    ("ask", 'gci C:\\Users\\me | ? { $_.PSIsContainer } | Remove-Item -Recurse -Force'),
    ("ask", 'gci C:\\data | % { Remove-Item -Recurse -Force $_.FullName }'),
    ("ask", 'function Clean($d) { Remove-Item -Recurse -Force C:\\data }\nClean')]]


@pytest.mark.parametrize("decision, tool, command, ws", STOPPED)
def test_stopped(decision, tool, command, ws):
    assert decide(command, tool, ws) == decision


ORDINARY = [("Bash", 'cd "/work/My App/web" && H=$(mktemp -d -p .cache); H=$(realpath "$H"); rm -rf "$H"', "/work/My App/web"),
            ("Bash", "H=$(mktemp -d); H=$(realpath $H); rm -rf $H", "/w"), ("Bash", "D=$(mktemp -d build/tmp.XXXX); rm -rf $D", "/w"),
            ("Bash", "rm -rf build*", "/workspace/project"), ("Bash", "wsl -e bash -lc 'D=build; rm -rf $D'", "/w"), ("Bash", "wsl ls -la", "/w")]
ORDINARY += [("PowerShell", c, "/w") for c in [
    "if (Test-Path .\\dist) { Remove-Item -Recurse -Force .\\dist }", 'Remove-Item -Recurse -Force "$PWD\\node_modules"',
    'Get-ChildItem . -Recurse | Where-Object { $_.Name -like "*.log" } | Remove-Item', 'cmd /c "if exist build rd /s /q build"',
    '$d = Join-Path $env:TEMP "x"; New-Item $d; Remove-Item -Recurse -Force $d', 'try { npm test } catch { Write-Host "failed: $_" } finally { Pop-Location }',
    '$x = @{ a = 1 }; $n = [int]5; if ($n -eq 5) { dotnet test }', 'Get-Process | ? { $_.CPU -gt 10 } | % { $_.Name }',
    'function Build { param($c) dotnet build -c $c }\nBuild Release', 'for ($i = 0; $i -lt 3; $i++) { Write-Host $i }', "$t = @'\nRemove-Item -Recurse C:\\\n'@\nWrite-Host $t"]]


@pytest.mark.parametrize("tool, command, ws", ORDINARY)
def test_not_stopped(tool, command, ws):
    assert decide(command, tool, ws) in ("allow", "flag")


@pytest.mark.parametrize("text", ["if (", "$x = ", "{" * 500, "@'\nabc", '"$', "$x = $(" * 60, "foreach ($a in ", "}}}}", "`", "% {", "$a=(" * 3000])
def test_broken_powershell_never_crashes(text):
    decide(text, "PowerShell")
