"""No handler may call a store method that can check ledger access without saying whether it does.

Those parameters default to "no check" for the CLI and the worker. A web, MCP or bridge call that
leaves them out compiles, passes a happy-path test and exposes a workspace; so leaving them out is
an error here unless the call is listed with the check that already covers it.
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src/accounts_library"
CHECKS = {"authorize_actor_ledger", "enforce_ledger_access", "authorize_background_actor"}
CALLERS = (
    "web_api", "web_bridge", "mcp_server", "library_service", "ingest", "observed_inventory", "freshness",
    "reading", "translation", "decoded_view",
)

_LEDGER_FIRST = "the handler authorised person and ledger before this read"
_WRITE_RECHECKS = "a lookup by person; the write that follows checks access again in its own transaction"
_IN_TX = "runs on the connection of an atomic_write that checked access"
_READER = "a helper for callers that authorised the ledger; it lists only what the person may see"
COVERED = {
    ("web_api", "_scan_unmapped_in_tx", "list_documents"): (1, _LEDGER_FIRST),
    ("web_api", "_compute", "get_document"): (1, _LEDGER_FIRST),
    ("web_api", "_api_document_patch", "get_document"): (1, _WRITE_RECHECKS),
    ("web_api", "_api_document_delete", "get_document"): (1, _LEDGER_FIRST),
    ("web_api", "_load_account_data", "list_accounts"): (1, _LEDGER_FIRST),
    ("web_api", "_trashed_for_write", "get_document"): (1, _LEDGER_FIRST),
    ("web_bridge", "account_display_name", "list_accounts"): (1, _READER),
    ("web_bridge", "_load_account_fetch_options", "list_accounts"): (1, _LEDGER_FIRST),
    ("web_bridge", "_compute_auto_plan", "list_accounts"): (1, _LEDGER_FIRST),
    ("web_bridge", "_poll_and_finalize_bridge_job", "list_documents"): (1, "the job was started by this person"),
    ("mcp_server", "library_trash_document", "get_document"): (1, _LEDGER_FIRST),
    ("mcp_server", "library_update_document", "get_document"): (2, _WRITE_RECHECKS),
    ("mcp_server", "library_restore_document", "get_document"): (1, _LEDGER_FIRST),
    ("ingest", "commit_manifest", "record_capture_event"): (1, _IN_TX),
    ("ingest", "commit_manifest", "record_observed_portal"): (1, _IN_TX),
    ("ingest", "commit_manifest", "touch_accounts_last_synced"): (2, _IN_TX),
    ("ingest", "record_ingest_completion", "record_capture_event"): (1, _IN_TX),
    ("ingest", "record_ingest_completion", "record_observed_portal"): (1, _IN_TX),
    ("ingest", "record_ingest_completion", "touch_accounts_last_synced"): (2, _IN_TX),
    ("ingest", "record_ingest_completion", "get_document"): (1, _READER),
    ("observed_inventory", "build_observed_provider_panel", "list_accounts"): (1, _READER),
    ("freshness", "build_ledger_coverage", "list_accounts"): (2, _READER),
    ("translation", "section_english", "get_document"): (1, _READER),
}


def _checkable_methods() -> dict[str, set[str]]:
    tree = ast.parse((SRC / "store.py").read_text(encoding="utf-8"))
    return {
        node.name: checks
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and not node.name.startswith("_")
        and (checks := {a.arg for a in node.args.kwonlyargs} & CHECKS)
    }


def _silent_calls(module: str, source: str, methods: dict[str, set[str]]) -> Counter[tuple[str, str, str]]:
    found: Counter[tuple[str, str, str]] = Counter()

    def visit(node: ast.AST, function: str) -> None:
        for child in ast.iter_child_nodes(node):
            inside = child.name if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef) else function
            if (
                isinstance(child, ast.Call)
                and isinstance(child.func, ast.Attribute)
                and child.func.attr in methods
                and "store" in ast.unparse(child.func.value)
                and not {k.arg for k in child.keywords} & methods[child.func.attr]
            ):
                found[(module, inside, child.func.attr)] += 1
            visit(child, inside)

    visit(ast.parse(source), "<module>")
    return found


def test_every_handler_states_its_access_check() -> None:
    methods = _checkable_methods()
    assert {"list_documents", "trash_document", "ingest_bytes"} <= set(methods)
    found: Counter[tuple[str, str, str]] = Counter()
    present = [m for m in CALLERS if (SRC / f"{m}.py").is_file()]  # the public export leaves some out
    assert {"web_api", "mcp_server", "ingest"} <= set(present)
    for module in present:
        found += _silent_calls(module, (SRC / f"{module}.py").read_text(encoding="utf-8"), methods)
    assert dict(found) == {call: count for call, (count, _why) in COVERED.items() if call[0] in present}


def test_the_guard_notices_a_new_silent_call() -> None:
    source = "def handler(store, person):\n    return store.list_documents(person, ledger_id='x')\n"
    assert _silent_calls("web_api", source, _checkable_methods()) == {("web_api", "handler", "list_documents"): 1}
    stated = source.replace("ledger_id='x'", "ledger_id='x', enforce_ledger_access=True")
    assert not _silent_calls("web_api", stated, _checkable_methods())
