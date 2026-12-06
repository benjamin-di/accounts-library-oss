"""Public OSS hygiene gate, packaging checks, and synthetic demo quickstart tests."""

from __future__ import annotations

import base64
import json
import re
import tomllib
from pathlib import Path

import pytest

import accounts_library
from accounts_library.cli import main as cli_main
from accounts_library.store import LibraryStore

ROOT = Path(__file__).resolve().parents[1]

PUBLIC_SRC_FILES = [
    ROOT / "src/accounts_library/__init__.py",
    ROOT / "src/accounts_library/cas.py",
    ROOT / "src/accounts_library/catalog.py",
    ROOT / "src/accounts_library/cli.py",
    ROOT / "src/accounts_library/demo.py",
    ROOT / "src/accounts_library/extractors.py",
    ROOT / "src/accounts_library/fetch_jobs.py",
    ROOT / "src/accounts_library/freshness.py",
    ROOT / "src/accounts_library/ingest.py",
    ROOT / "src/accounts_library/mcp_server.py",
    ROOT / "src/accounts_library/models.py",
    ROOT / "src/accounts_library/periods.py",
    ROOT / "src/accounts_library/policy.py",
    ROOT / "src/accounts_library/search.py",
    ROOT / "src/accounts_library/sources_config.py",
    ROOT / "src/accounts_library/store.py",
    ROOT / "src/accounts_library/sync_plan.py",
    ROOT / "src/accounts_library/web_api.py",
    ROOT / "src/accounts_library/worker.py",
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
    ROOT / "src/accounts_library/web_static/assets/jobs.js",
    ROOT / "src/accounts_library/web_static/assets/reader.js",
    ROOT / "src/accounts_library/web_static/assets/triage.js",
    ROOT / "src/accounts_library/web_static/assets/views.js",
]

PUBLIC_DOCS_AND_EXAMPLES = [
    ROOT / "LICENSE",
    ROOT / "README.md",
    ROOT / "Dockerfile",
    ROOT / "docker-compose.example.yml",
    ROOT / "examples/accounts-index.example.yaml",
    ROOT / "examples/sources.example.yaml",
]

PUBLIC_TEST_FILES = [
    ROOT / "tests/test_slice1_oss_prep.py",
    ROOT / "tests/test_slice2_migrations_and_schema.py",
    ROOT / "tests/test_slice3_standalone_and_mcp.py",
    ROOT / "tests/test_slice4_sources_and_bridge.py",
    ROOT / "tests/js/core.test.mjs",
]

# Encoded so this exported test file itself never embeds personal/fleet literals.
_DENYLIST_B64 = (
    "ZGlja2dpZXNzZXI=",
    "c29waGll",
    "c3lkaWNrZ2llc3Nlcg==",
    "Y3lkaWNfZWRvYw==",
    "aG91c2Vob2xkLWFjY291bnRz",
    "cG9ydGZvbGlvLXJlcG9ydGluZw==",
    "ZnJlZWRvbTI0",
    "bG9uZXN0YXI=",
    "YmFua2ludGVy",
    "dmlzZWNh",
    "bGd0X3NmdHA=",
    "bGFwdG9wX3J1bm5lcg==",
    "bGFwdG9wLWJyaWRnZQ==",
    "cGl4ZWw=",
)
_USER_FACING_DENYLIST_B64 = ("d2h4MQ==",)
_WORD_DENYLIST_B64 = (
    "aHNiYw==",
    "d29vZA==",
    "bGd0",
    "d2lraS1leHRyYWN0b3I=",
)

_DENYLIST_TERMS = tuple(base64.b64decode(item).decode("ascii") for item in _DENYLIST_B64)
_USER_FACING_DENYLIST_TERMS = tuple(
    base64.b64decode(item).decode("ascii") for item in _USER_FACING_DENYLIST_B64
)
_WORD_DENYLIST_RE = re.compile(
    r"\b(?:"
    + "|".join(re.escape(base64.b64decode(item).decode("ascii")) for item in _WORD_DENYLIST_B64)
    + r")\b",
    re.IGNORECASE,
)

_RFC1918_RE = re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")


def test_public_files_have_no_denylist_rfc1918_or_iban_literals() -> None:
    all_public_files = [
        *PUBLIC_SRC_FILES,
        *PUBLIC_STATIC_FILES,
        *PUBLIC_DOCS_AND_EXAMPLES,
        *PUBLIC_TEST_FILES,
    ]
    for path in all_public_files:
        assert path.is_file(), f"Missing expected public file: {path}"
        text = path.read_text(encoding="utf-8")
        lower = text.lower()
        for term in _DENYLIST_TERMS:
            assert term not in lower, f"Denylist term found in public file: {path.relative_to(ROOT)}"
        assert not _WORD_DENYLIST_RE.search(text), f"Word-bounded denylist term found in public file: {path.relative_to(ROOT)}"
        assert not _RFC1918_RE.search(text), f"RFC1918 IP literal found in {path.relative_to(ROOT)}"
        assert not _IBAN_RE.search(text), f"IBAN-like literal found in {path.relative_to(ROOT)}"

    for path in (*PUBLIC_DOCS_AND_EXAMPLES, *PUBLIC_STATIC_FILES):
        lower = path.read_text(encoding="utf-8").lower()
        for term in _USER_FACING_DENYLIST_TERMS:
            assert term not in lower, f"Internal extractor token found in {path.relative_to(ROOT)}"


def test_version_matches_pyproject() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert accounts_library.__version__ == pyproject["project"]["version"]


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
