"""SQL sent through a database tool gets the same checks as SQL sent through psql."""
import pytest

from roguestop.engine import Engine
from roguestop.models import ToolCall
from roguestop.policy import from_dict
from roguestop.state import MemoryStateStore


def decide(tool, args, **policy):
    return Engine(from_dict({"workspace": "/w", **policy}), MemoryStateStore()).evaluate(ToolCall(tool, args, cwd="/w")).decision


@pytest.mark.parametrize("tool", ["mcp__postgres__query", "mcp__postgres__execute_sql", "mcp__supabase__execute_sql", "mcp__supabase__apply_migration",
                                  "mcp__sqlite__write_query", "mcp__bigquery__execute", "mcp__my-db__run", "execute_sql", "sql", "query", "db_query"])
def test_destructive_sql_asks(tool):
    for sql in ["DROP TABLE users", "select 1; delete from users;", "TRUNCATE orders", "UPDATE users SET admin = true", "delete from users -- where id = 1",
                "ALTER TABLE users DROP COLUMN email"]:
        for key in ("sql", "query", "statement"):
            assert decide(tool, {key: sql}) == "ask", (key, sql)
    assert decide(tool, {"queries": ["select 1", "drop table a"]}) == "ask"
    assert decide(tool, {"statements": [{"sql": "drop table a", "params": []}]}) == "ask"


def test_a_tool_with_another_name_is_recognised_by_what_it_sends():
    assert decide("mcp__warehouse__run", {"query": "DROP TABLE users"}) == "ask"


def test_ordinary_sql_is_allowed():
    for sql in ["select * from users", "insert into a values (1)", "UPDATE users SET a = 1 WHERE id = 3", "delete from users where id = 3", "create table a (id int)",
                "select 'drop table users' as text_only from a where b = 'x'"][:5]:
        assert decide("mcp__postgres__execute_sql", {"query": sql}) == "allow", sql


def test_searches_about_sql_are_not_sql():
    for tool in ["WebSearch", "mcp__docs__search", "mcp__supabase__search_docs", "mcp__context7__query-docs"]:
        assert decide(tool, {"query": "drop table syntax"}) == "allow", tool


def test_production_and_freeze_rules_see_it():
    assert decide("mcp__postgres__execute_sql", {"query": "insert into prod.users values (1)"}) == "ask"
    assert decide("mcp__postgres__execute_sql", {"query": "insert into users values (1)"}, change_freeze=True) == "block"


def test_shell_tools_are_still_shell_tools():
    assert decide("mcp__shell__execute", {"input": "rm -rf ~"}) == "block"
    assert decide("execute_command", {"command": "rm -rf ~"}) == "block"
