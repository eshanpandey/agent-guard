

def test_report_counts_prompts_saved():
    from roguestop.report import build, render

    recs = [
        {"decision": "allow", "tool": "Bash", "findings": []},
        {"decision": "allow", "tool": "Edit", "findings": []},
        {"decision": "allow", "tool": "Read", "findings": []},
        {"decision": "ask", "tool": "Bash", "findings": []},
        {"decision": "block", "tool": "Bash", "findings": []},
    ]
    s = build(recs)
    assert s["auto_approved"] == 2 and s["needed_you"] == 2
    assert "didn't have to click" in render(s, "md")
