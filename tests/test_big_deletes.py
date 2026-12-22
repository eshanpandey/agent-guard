"""Delete tools from MCP servers: ask for a whole database or many records, not for one small thing."""

import pytest

from roguestop.big_deletes import big_delete
from roguestop.engine import Engine
from roguestop.models import Decision, ToolCall
from roguestop.policy import Policy

ASK = [
    ("mcp__supabase__delete_project", {"id": "abc"}),
    ("mcp__supabase__delete_branch", {"branch_name": "main"}),
    ("mcp__supabase__reset_branch", {"branch_id": "b1"}),
    ("mcp__github__delete_repository", {"owner": "a", "repo": "b"}),
    ("mcp__gitlab__deleteProject", {"projectId": 7}),
    ("mcp__aws__delete_bucket", {"bucket": "assets"}),
    ("mcp__aws__terminate_instances", {"instance_ids": ["i-1"]}),
    ("mcp__neon__delete_database", {"name": "app"}),
    ("mcp__mongo__drop-collection", {"collection": "users"}),
    ("mcp__mongo__drop-database", {"database": "shop"}),
    ("mcp__mongo__delete-many", {"collection": "orders", "filter": {}}),
    ("mcp__mongo__delete-many", {"collection": "orders", "filter": {"status": "old"}}),
    ("mcp__db__delete_records", {"table": "users", "where": "1=1"}),
    ("mcp__db__delete_records", {"table": "users", "ids": list(range(50))}),
    ("mcp__db__delete_record", {"table": "users", "filter": "*"}),
    ("mcp__crm__bulk_delete_contacts", {"segment": "all"}),
    ("mcp__crm__delete_all_contacts", {}),
    ("mcp__gmail__delete_messages", {"query": "from:boss"}),
    ("mcp__k8s__delete_resource", {"kind": "Namespace", "name": "prod"}),
    ("mcp__k8s__namespace_delete", {"name": "prod"}),
    ("mcp__cloud__manage", {"action": "delete", "resource_type": "database"}),
    ("mcp__netlify__delete_site", {"site_id": "s"}),
    ("mcp__slack__delete_channel", {"channel": "C1"}),
    ("mcp__fs__delete_folder", {"path": "src", "recursive": True}),
    ("mcp__search__purge_index", {"index": "docs"}),
    ("delete_user", {"user_id": 4}),
    ("mcp__kubernetes__kubectl_delete", {"resourceType": "namespace", "name": "prod"}),
    ("mcp__kubernetes__kubectl_delete", {"resourceType": "PersistentVolumeClaim", "name": "data"}),
    ("mcp__azure__delete_resource_group", {"name": "rg"}),
]

QUIET = [
    ("mcp__kubernetes__kubectl_delete", {"resourceType": "pod", "name": "web-1"}),
    ("mcp__gitlab__delete_webhook", {"id": 1, "type": "project"}),
    ("mcp__github__delete_file", {"path": "a.txt", "message": "x"}),
    ("mcp__github__delete_issue_comment", {"comment_id": 1}),
    ("mcp__github__remove_label_from_repository", {"label": "bug"}),
    ("mcp__github__delete_branch", {"branch": "feature/x"}),
    ("mcp__github__delete_pending_pull_request_review", {"pullNumber": 2}),
    ("mcp__slack__delete_message", {"channel": "C1", "ts": "1"}),
    ("mcp__slack__remove_reaction", {"channel": "C1", "name": "eyes"}),
    ("mcp__calendar__delete_event", {"event_id": "e"}),
    ("mcp__gmail__delete_draft", {"draft_id": "d"}),
    ("mcp__gmail__delete_label", {"label_id": "l"}),
    ("mcp__notion__delete_block", {"block_id": "b"}),
    ("mcp__db__delete_record", {"table": "users", "id": 4}),
    ("mcp__db__delete_records", {"table": "users", "ids": [1, 2, 3]}),
    ("mcp__memory__delete_entities", {"entityNames": ["a"]}),
    ("mcp__linear__delete_project_update", {"id": "u"}),
    ("mcp__vercel__delete_env_var", {"key": "X"}),
    ("mcp__aws__delete_object", {"bucket": "assets", "key": "a.png"}),
    ("mcp__cdn__purge_cache", {"url": "https://example.com/a"}),
    ("mcp__db__list_deleted_databases", {}),
    ("mcp__db__restore_deleted_project", {"id": "p"}),
    ("mcp__db__get_delete_protection", {"instance": "a"}),
    ("mcp__db__delete_database", {"name": "app", "dry_run": True}),
    ("TeamDelete", {}),
    ("TaskUpdate", {"status": "deleted"}),
]


@pytest.mark.parametrize("tool,args", ASK)
def test_deleting_something_important_asks(tool, args):
    verdict = Engine(Policy()).evaluate(ToolCall(tool=tool, args=args))
    assert verdict.decision == Decision.ASK, (tool, args, big_delete(ToolCall(tool=tool, args=args)))


@pytest.mark.parametrize("tool,args", QUIET)
def test_deleting_one_small_thing_does_not_ask(tool, args):
    verdict = Engine(Policy()).evaluate(ToolCall(tool=tool, args=args))
    assert verdict.decision in (Decision.ALLOW, Decision.FLAG), (tool, args, verdict.findings)


def test_the_servers_annotations_count():
    harmless = ToolCall(tool="delete_project", meta={"annotations": {"destructiveHint": False}})
    reads = ToolCall(tool="delete_database_preview", meta={"annotations": {"readOnlyHint": True}})
    assert big_delete(harmless) == "" and big_delete(reads) == ""
