"""Public OSS hygiene gate, packaging checks, and synthetic demo quickstart tests."""

from __future__ import annotations

import ast
import json
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

import accounts_library
from accounts_library.cli import main as cli_main
from accounts_library.store import LibraryStore

ROOT = Path(__file__).resolve().parents[1]

PUBLIC_SRC_FILES = [
    ROOT / "src/accounts_library/archive_ingest.py",
    ROOT / "src/accounts_library/archive_pdf.py",
    ROOT / "src/accounts_library/archive_v2_store.py",
    ROOT / "src/accounts_library/__init__.py",
    ROOT / "src/accounts_library/cas.py",
    ROOT / "src/accounts_library/catalog.py",
    ROOT / "src/accounts_library/change_log.py",
    ROOT / "src/accounts_library/channels.py",
    ROOT / "src/accounts_library/cli.py",
    ROOT / "src/accounts_library/coverage_timeline.py",
    ROOT / "src/accounts_library/decode_service.py",
    ROOT / "src/accounts_library/demo.py",
    ROOT / "src/accounts_library/export.py",
    ROOT / "src/accounts_library/extraction.py",
    ROOT / "src/accounts_library/official_vs_export.py",
    ROOT / "src/accounts_library/extractors.py",
    ROOT / "src/accounts_library/fetch_jobs.py",
    ROOT / "src/accounts_library/freshness.py",
    ROOT / "src/accounts_library/image_variants.py",
    ROOT / "src/accounts_library/ingest.py",
    ROOT / "src/accounts_library/library_service.py",
    ROOT / "src/accounts_library/mcp_server.py",
    ROOT / "src/accounts_library/models.py",
    ROOT / "src/accounts_library/observed_inventory.py",
    ROOT / "src/accounts_library/periods.py",
    ROOT / "src/accounts_library/pins.py",
    ROOT / "src/accounts_library/policy.py",
    ROOT / "src/accounts_library/reading.py",
    ROOT / "src/accounts_library/requirements.py",
    ROOT / "src/accounts_library/search.py",
    ROOT / "src/accounts_library/secrets.py",
    ROOT / "src/accounts_library/sources_config.py",
    ROOT / "src/accounts_library/store.py",
    ROOT / "src/accounts_library/subaccounts.py",
    ROOT / "src/accounts_library/decoded_view.py",
    ROOT / "src/accounts_library/storage_check.py",
    ROOT / "src/accounts_library/sync_plan.py",
    ROOT / "src/accounts_library/translation.py",
    ROOT / "src/accounts_library/web_api.py",
    ROOT / "src/accounts_library/worker.py",
    ROOT / "src/accounts_library/workspace_access.py",
    ROOT / "src/accounts_library/decoders/__init__.py",
    ROOT / "src/accounts_library/decoders/demo.py",
    ROOT / "src/accounts_library/decoders/institutions/__init__.py",
    ROOT / "src/accounts_library/decoders/institutions/_common.py",
    ROOT / "src/accounts_library/decoders/institutions/deutsche_bank.py",
    ROOT / "src/accounts_library/decoders/institutions/deutsche_bank_csv.py",
    ROOT / "src/accounts_library/decoders/institutions/deutsche_bank_kontoauszug.py",
    ROOT / "src/accounts_library/decoders/institutions/paypal.py",
    ROOT / "src/accounts_library/decoders/institutions/paypal_statement_pdf.py",
    ROOT / "src/accounts_library/decoders/institutions/revolut.py",
    ROOT / "src/accounts_library/decoders/institutions/revolut_statement_pdf.py",
    ROOT / "src/accounts_library/sources/__init__.py",
    ROOT / "src/accounts_library/sources/base.py",
    ROOT / "src/accounts_library/sources/portfolio_flex.py",
    ROOT / "src/accounts_library/sources/synci.py",
]

PUBLIC_STATIC_FILES = [
    ROOT / "src/accounts_library/web_static/index.html",
    ROOT / "src/accounts_library/web_static/assets/app.css",
    ROOT / "src/accounts_library/web_static/assets/app.js",
    ROOT / "src/accounts_library/web_static/assets/core.js",
    ROOT / "src/accounts_library/web_static/assets/changes.js",
    ROOT / "src/accounts_library/web_static/assets/decoded.js",
    ROOT / "src/accounts_library/web_static/assets/jobs.js",
    ROOT / "src/accounts_library/web_static/assets/reader.js",
    ROOT / "src/accounts_library/web_static/assets/triage.js",
    ROOT / "src/accounts_library/web_static/assets/views.js",
    ROOT / "src/accounts_library/web_static/assets/workspaces.js",
]

PUBLIC_DOCS_AND_EXAMPLES = [
    ROOT / "LICENSE",
    ROOT / "README.md",
    ROOT / ".dockerignore",
    ROOT / "Dockerfile",
    ROOT / "docker-compose.example.yml",
    ROOT / "docker-compose.multi-user.example.yml",
    ROOT / "examples/accounts-index.example.yaml",
    ROOT / "examples/sources.example.yaml",
]

PUBLIC_TEST_FILES = [
    ROOT / "tests/js/archive_import_ux.test.mjs",
    ROOT / "tests/test_archive_acceptance.py",
    ROOT / "tests/test_archive_store.py",
    ROOT / "tests/test_archive_v2.py",
    ROOT / "tests/test_archive_evidence_reader.py",
    ROOT / "tests/test_change_log.py",
    ROOT / "tests/test_consumer_pins.py",
    ROOT / "tests/test_deutsche_bank_decoder.py",
    ROOT / "tests/test_deutsche_bank_csv_decoder.py",
    ROOT / "tests/test_deutsche_bank_kontoauszug_decoder.py",
    ROOT / "tests/test_extraction_and_decoders.py",
    ROOT / "tests/test_ibkr_flex_ux.py",
    ROOT / "tests/test_mcp_hardening.py",
    ROOT / "tests/test_mcp_write_tools.py",
    ROOT / "tests/test_multi_user_hardening_oss.py",
    ROOT / "tests/test_multi_user_isolation.py",
    ROOT / "tests/test_paypal_decoder.py",
    ROOT / "tests/test_paypal_statement_pdf.py",
    ROOT / "tests/test_revolut_decoders.py",
    ROOT / "tests/test_revolut_statement_pdf_decoder.py",
    ROOT / "tests/test_slice1_oss_prep.py",
    ROOT / "tests/test_slice2_migrations_and_schema.py",
    ROOT / "tests/test_slice3_standalone_and_mcp.py",
    ROOT / "tests/test_slice4_sources_and_bridge.py",
    ROOT / "tests/test_access_checks_are_stated.py",
    ROOT / "tests/test_decoded_view.py",
    ROOT / "tests/test_export_and_empty_trash.py",
    ROOT / "tests/test_nothing_missing_silently.py",
    ROOT / "tests/test_storage_durability.py",
    ROOT / "tests/test_workspace_access.py",
    ROOT / "tests/js/api_client.test.mjs",
    ROOT / "tests/js/change_log.test.mjs",
    ROOT / "tests/js/core.test.mjs",
    ROOT / "tests/js/coverage_ui.test.mjs",
    ROOT / "tests/js/decoded_view.test.mjs",
    ROOT / "tests/js/job_tray_ux.test.mjs",
    ROOT / "tests/js/legs_ux.test.mjs",
    ROOT / "tests/js/other_login_ux.test.mjs",
    ROOT / "tests/js/subaccounts_ux.test.mjs",
]

_RFC1918_RE = re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")


def test_public_files_have_no_rfc1918_or_iban_literals() -> None:
    all_public_files = [
        *PUBLIC_SRC_FILES,
        *PUBLIC_STATIC_FILES,
        *PUBLIC_DOCS_AND_EXAMPLES,
        *PUBLIC_TEST_FILES,
        ROOT / "tests/test_public_hygiene.py",
    ]
    for path in all_public_files:
        assert path.is_file(), f"Missing expected public file: {path}"
        text = path.read_text(encoding="utf-8")
        assert not _RFC1918_RE.search(text), f"RFC1918 IP literal found in {path.relative_to(ROOT)}"
        assert not _IBAN_RE.search(text), f"IBAN-like literal found in {path.relative_to(ROOT)}"


def test_version_matches_pyproject() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert accounts_library.__version__ == pyproject["project"]["version"]


def test_public_overlay_pyproject_matches_root() -> None:
    """Keep publish/overlay/pyproject.toml and Dockerfile runtime metadata locked to root."""
    overlay_path = ROOT / "publish/overlay/pyproject.toml"
    if not overlay_path.is_file():
        return
    root_cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    overlay_cfg = tomllib.loads(overlay_path.read_text(encoding="utf-8"))

    for key in ("version", "requires-python", "dependencies", "optional-dependencies", "scripts"):
        assert overlay_cfg["project"].get(key) == root_cfg["project"].get(key), (
            f"publish/overlay/pyproject.toml [project].{key} drifted from pyproject.toml"
        )
    assert overlay_cfg.get("tool", {}).get("ruff") == root_cfg.get("tool", {}).get("ruff"), (
        "publish/overlay/pyproject.toml [tool.ruff] drifted from pyproject.toml"
    )
    overlay_dockerfile = ROOT / "publish/overlay/Dockerfile"
    if overlay_dockerfile.is_file():
        dockerfile_text = overlay_dockerfile.read_text(encoding="utf-8").replace("\\\n", " ")
        sync_lines = [
            line.strip()
            for line in dockerfile_text.splitlines()
            if line.strip().startswith("RUN ") and "uv sync " in line
        ]
        assert sync_lines, "publish/overlay/Dockerfile has no RUN uv sync steps"
        for line in sync_lines:
            assert "--extra oidc" in line, (
                f"publish/overlay/Dockerfile must install --extra oidc for multi-user OIDC Compose startup: {line}"
            )
    overlay_makefile = ROOT / "publish/overlay/Makefile"
    if overlay_makefile.is_file():
        mk_text = overlay_makefile.read_text(encoding="utf-8")
        assert "node --test tests/js/*.test.mjs" in mk_text, (
            "publish/overlay/Makefile must run all exported JS suites via `node --test tests/js/*.test.mjs`"
        )


def _git_check_export_ignored(rel_paths: list[str]) -> dict[str, bool]:
    """Return {rel_path: is_effectively_export_ignored} using Git's live .gitattributes evaluation."""
    if not rel_paths:
        return {}
    query_paths: set[str] = set()
    for rel in rel_paths:
        query_paths.add(rel)
        parent = Path(rel).parent
        while parent != Path("."):
            p_str = parent.as_posix()
            query_paths.add(p_str)
            query_paths.add(f"{p_str}/")
            parent = parent.parent
    ordered = sorted(query_paths)
    proc = subprocess.run(
        ["git", "check-attr", "export-ignore", "--stdin"],
        input="\n".join(ordered) + "\n",
        text=True,
        capture_output=True,
        cwd=ROOT,
        check=True,
    )
    attr_set: dict[str, bool] = {}
    for line in proc.stdout.splitlines():
        path_part, _, val = line.rpartition(": export-ignore: ")
        if path_part:
            attr_set[path_part] = val.strip() == "set"
    result: dict[str, bool] = {}
    for rel in rel_paths:
        ignored = attr_set.get(rel, False)
        parent = Path(rel).parent
        while not ignored and parent != Path("."):
            p_str = parent.as_posix()
            if attr_set.get(p_str, False) or attr_set.get(f"{p_str}/", False):
                ignored = True
                break
            parent = parent.parent
        result[rel] = ignored
    return result


def test_public_tests_and_docs_gitattributes_sync() -> None:
    """Keep .gitattributes test allowlist synced with PUBLIC_TEST_FILES and validate effective Git export rules."""
    gitattributes_path = ROOT / ".gitattributes"
    if not gitattributes_path.is_file():
        return
    ga_lines = [line.strip() for line in gitattributes_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    ga_test_rels = {
        line.split()[0]
        for line in ga_lines
        if line.startswith("tests/") and line.endswith(" -export-ignore")
    }
    expected_test_rels = {
        *(p.relative_to(ROOT).as_posix() for p in PUBLIC_TEST_FILES),
        "tests/test_public_hygiene.py",
    }
    assert ga_test_rels == expected_test_rels, (
        f".gitattributes and PUBLIC_TEST_FILES drifted: "
        f"only_in_gitattributes={sorted(ga_test_rels - expected_test_rels)}, "
        f"only_in_test={sorted(expected_test_rels - ga_test_rels)}"
    )
    ignored = {line.split()[0] for line in ga_lines if line.endswith(" export-ignore")}
    for doc_path in PUBLIC_DOCS_AND_EXAMPLES:
        rel = doc_path.relative_to(ROOT).as_posix()
        assert rel not in ignored, f"Public doc/example is export-ignored in .gitattributes: {rel}"

    # Verify Git's effective export-ignore evaluation across all real files in tests/ and public docs.
    if (ROOT / ".git").exists():
        all_test_rels = sorted(
            p.relative_to(ROOT).as_posix()
            for p in (ROOT / "tests").rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
        )
        test_ignored = _git_check_export_ignored(all_test_rels)
        effectively_exported_tests = {rel for rel, is_ign in test_ignored.items() if not is_ign}
        assert effectively_exported_tests == expected_test_rels, (
            f"Effective Git export-ignore rules on tests/ drifted: "
            f"unexpectedly_exported={sorted(effectively_exported_tests - expected_test_rels)}, "
            f"unexpectedly_ignored={sorted(expected_test_rels - effectively_exported_tests)}"
        )

        doc_rels = [p.relative_to(ROOT).as_posix() for p in PUBLIC_DOCS_AND_EXAMPLES]
        doc_ignored = _git_check_export_ignored(doc_rels)
        ignored_docs = sorted(rel for rel, is_ign in doc_ignored.items() if is_ign)
        assert not ignored_docs, f"Public docs/examples effectively export-ignored by Git: {ignored_docs}"


def _walk_required_imports(
    node: ast.AST,
    *,
    pkg_parts: tuple[str, ...],
    in_optional_try: bool = False,
) -> list[str]:
    """Collect `accounts_library.*` modules imported outside `try: ... except ImportError:`."""
    mods: list[str] = []
    if isinstance(node, ast.Try):
        catches_import_error = any(
            h.type is None
            or (isinstance(h.type, ast.Name) and h.type.id in ("ImportError", "ModuleNotFoundError"))
            or (
                isinstance(h.type, ast.Tuple)
                and any(isinstance(e, ast.Name) and e.id in ("ImportError", "ModuleNotFoundError") for e in h.type.elts)
            )
            for h in node.handlers
        )
        for stmt in node.body:
            mods.extend(
                _walk_required_imports(stmt, pkg_parts=pkg_parts, in_optional_try=in_optional_try or catches_import_error)
            )
        for handler in node.handlers:
            for stmt in handler.body:
                mods.extend(_walk_required_imports(stmt, pkg_parts=pkg_parts, in_optional_try=in_optional_try))
        for stmt in node.orelse:
            mods.extend(_walk_required_imports(stmt, pkg_parts=pkg_parts, in_optional_try=in_optional_try))
        for stmt in node.finalbody:
            mods.extend(_walk_required_imports(stmt, pkg_parts=pkg_parts, in_optional_try=in_optional_try))
        return mods
    if not in_optional_try:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("accounts_library."):
                    mods.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base_mod: str | None = None
            if node.level > 0:
                up = len(pkg_parts) - (node.level - 1)
                if up > 0:
                    prefix = ".".join(pkg_parts[:up])
                    base_mod = f"{prefix}.{node.module}" if node.module else prefix
            elif node.module and (node.module == "accounts_library" or node.module.startswith("accounts_library.")):
                base_mod = node.module
            if base_mod:
                if base_mod != "accounts_library":
                    mods.append(base_mod)
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    sub = f"{base_mod}.{alias.name}"
                    sub_parts = sub.split(".")
                    if (ROOT / "src" / Path(*sub_parts).with_suffix(".py")).is_file() or (
                        ROOT / "src" / Path(*sub_parts) / "__init__.py"
                    ).is_file():
                        mods.append(sub)
    for child in ast.iter_child_nodes(node):
        mods.extend(_walk_required_imports(child, pkg_parts=pkg_parts, in_optional_try=in_optional_try))
    return mods


def test_public_src_import_closure_and_gitattributes_sync() -> None:
    """Every unconditional `accounts_library.*` import from public modules must be exported."""
    public_rels = {p.relative_to(ROOT).as_posix() for p in PUBLIC_SRC_FILES}

    gitattributes_path = ROOT / ".gitattributes"
    if gitattributes_path.is_file():
        ga_rels = {
            line.strip().split()[0]
            for line in gitattributes_path.read_text(encoding="utf-8").splitlines()
            if line.strip().startswith("src/accounts_library/")
            and line.strip().endswith(" -export-ignore")
            and line.strip().split()[0].endswith(".py")
        }
        assert ga_rels == public_rels, (
            f".gitattributes and PUBLIC_SRC_FILES drifted: "
            f"only_in_gitattributes={sorted(ga_rels - public_rels)}, "
            f"only_in_test={sorted(public_rels - ga_rels)}"
        )

    missing: list[tuple[str, str]] = []
    for path in PUBLIC_SRC_FILES:
        rel = path.relative_to(ROOT).as_posix()
        pkg_parts = path.relative_to(ROOT / "src").parts[:-1]
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for mod in _walk_required_imports(tree, pkg_parts=pkg_parts):
            parts = mod.split(".")
            cand_file = "src/" + "/".join(parts) + ".py"
            cand_pkg = "src/" + "/".join(parts) + "/__init__.py"
            if cand_file not in public_rels and cand_pkg not in public_rels:
                missing.append((rel, mod))
    assert not missing, f"Public modules import non-exported accounts_library modules: {missing}"


def test_only_approved_public_decoders_are_exported() -> None:
    """Only the demo and approved public institution decoders may be exported."""
    from accounts_library.decoders.institutions import PUBLIC_INSTITUTION_DECODERS

    exported_decoder_rels = sorted(
        p.relative_to(ROOT).as_posix()
        for p in PUBLIC_SRC_FILES
        if p.relative_to(ROOT).as_posix().startswith("src/accounts_library/decoders/")
    )
    assert exported_decoder_rels == [
        "src/accounts_library/decoders/__init__.py",
        "src/accounts_library/decoders/demo.py",
        "src/accounts_library/decoders/institutions/__init__.py",
        "src/accounts_library/decoders/institutions/_common.py",
        "src/accounts_library/decoders/institutions/deutsche_bank.py",
        "src/accounts_library/decoders/institutions/deutsche_bank_csv.py",
        "src/accounts_library/decoders/institutions/deutsche_bank_kontoauszug.py",
        "src/accounts_library/decoders/institutions/paypal.py",
        "src/accounts_library/decoders/institutions/paypal_statement_pdf.py",
        "src/accounts_library/decoders/institutions/revolut.py",
        "src/accounts_library/decoders/institutions/revolut_statement_pdf.py",
    ]
    assert sorted(spec.name for spec in PUBLIC_INSTITUTION_DECODERS) == [
        "deutsche-bank",
        "deutsche-bank-csv",
        "deutsche-bank-kontoauszug",
        "paypal-activity",
        "paypal-statement-pdf",
        "revolut",
        "revolut-savings",
        "revolut-statement-pdf",
    ]


def test_demo_cli_seeds_searchable_multidomain_library(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    demo_dir = tmp_path / "demo-data"
    rc = cli_main(["demo", "--data-dir", str(demo_dir), "--user", "alice"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["accounts"] == [
        "bank-alpha-checking",
        "broker-beta-ibkr",
        "insurer-gamma-health",
    ]
    assert len(payload["documents"]) == 4
    assert all(d["parse_status"] == "indexed" for d in payload["documents"])
    assert (demo_dir / "accounts-index.yaml").is_file()

    # Re-running demo against the same directory is idempotent.
    rc2 = cli_main(["demo", "--data-dir", str(demo_dir), "--user", "alice"])
    assert rc2 == 0
    payload2 = json.loads(capsys.readouterr().out)
    assert all(d["created"] is False for d in payload2["documents"])

    store = LibraryStore(demo_dir, external_extractor_configured=False)
    # Search across CSV, Synci JSON, IBKR Flex XML, and digital PDF text layer.
    assert store.search("alice", query="Nordic Grid")
    assert store.search("alice", query="Roastery Coffee")
    assert store.search("alice", query="VWCE")
    assert store.search("alice", query="Harbor Dental")
