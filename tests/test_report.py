

def test_report_counts_only_calls_RogueStop_approved():
    from roguestop.report import build, render

    recs = [
        {"decision": "allow", "tool": "Bash", "auto_approved": True, "findings": []},
        {"decision": "allow", "tool": "Edit", "auto_approved": True, "findings": []},
        {"decision": "allow", "tool": "Read", "findings": []},
        {"decision": "ask", "tool": "Bash", "findings": []},
        {"decision": "block", "tool": "Bash", "findings": []},
    ]
    s = build(recs)
    assert s["auto_approved"] == 2 and s["needed_you"] == 2
    assert "didn't have to click" in render(s, "md")


def test_report_says_when_auto_approve_is_off():
    from roguestop.report import build, render

    s = build([{"decision": "allow", "tool": "Bash", "findings": []}])
    assert s["auto_approved"] == 0
    assert "No calls were auto-approved" in render(s, "text")
