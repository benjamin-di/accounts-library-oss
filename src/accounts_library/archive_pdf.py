"""Run one bounded structural check before any archive bytes enter storage."""

import hashlib
import hmac
import io
import json
import re
import sys
from typing import Any

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_IBKR_ID_RE = re.compile(r"\b(D?[UFI][0-9]{6,9})\b", re.ASCII)
_IBKR_LABELLED_RE = re.compile(
    r"^[ \t]*Account(?: ID)?[ \t]*:?[ \t]+(D?[UFI][0-9]{6,9})[ \t]*$",
    re.MULTILINE | re.ASCII,
)


def _verify_ibkr_first_page_proof(
    reader: Any,
    source_id: str,
    expected_account_ref: str,
) -> bool:
    if not (_HEX64_RE.fullmatch(source_id) and _HEX64_RE.fullmatch(expected_account_ref)):
        return False
    try:
        raw_text = reader.pages[0].extract_text() or ""
    except Exception:
        return False
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    if len(text) >= 256 * 1024 or not re.search(r"(?m)^[ \t]*Activity Statement[ \t]*$", text):
        return False
    all_ids = set(_IBKR_ID_RE.findall(text))
    if len(all_ids) != 1:
        return False
    labelled_ids = set(_IBKR_LABELLED_RE.findall(text))
    if labelled_ids != all_ids:
        return False
    account_id = next(iter(all_ids))
    digest = hashlib.sha256(
        json.dumps(["ibkr-account-v1", source_id, account_id], separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return hmac.compare_digest(digest, expected_account_ref)


def main() -> None:
    if sys.platform == "linux":
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
        resource.setrlimit(resource.RLIMIT_CPU, (10, 10))

    ibkr_proof: tuple[str, str] | None = None
    if len(sys.argv) == 4 and sys.argv[1] == "--ibkr-proof":
        ibkr_proof = (sys.argv[2], sys.argv[3])
    elif len(sys.argv) != 1:
        return

    from pypdf import PdfReader
    from pypdf.errors import DependencyError, WrongPasswordError

    reader = PdfReader(io.BytesIO(sys.stdin.buffer.read((32 << 20) + 1)))
    if reader.is_encrypted:
        try:
            if not reader.decrypt(""):
                sys.stdout.write("restricted")
                return
        except (DependencyError, WrongPasswordError):
            sys.stdout.write("restricted")
            return
    if 0 < len(reader.pages) <= 2000 and all(page.get("/Type") == "/Page" for page in reader.pages):
        if ibkr_proof is not None and _verify_ibkr_first_page_proof(reader, ibkr_proof[0], ibkr_proof[1]):
            sys.stdout.write("valid:ibkr_verified")
        else:
            sys.stdout.write("valid")


if __name__ == "__main__":
    main()
