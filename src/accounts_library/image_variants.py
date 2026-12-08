"""On-demand WebP image derivatives with a bounded temporary disk cache.

Preserves immutable original bytes in CAS while serving fast WebP variants for
inline viewer (``view``) and screenshot card thumbnails (``thumb``).
"""

from __future__ import annotations

import io
import logging
import os
import re
import tempfile
import threading
from pathlib import Path

from PIL import Image, ImageOps

log = logging.getLogger("accounts_library.image_variants")

VALID_IMAGE_VARIANTS = frozenset({"view", "thumb"})
_TRANSCODE_MIMES = frozenset({"image/png", "image/jpeg", "image/webp"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

DEFAULT_CACHE_MAX_BYTES = 32 * 1024 * 1024
_MAX_IMAGE_AREA = 40_000_000

_VARIANT_SPECS: dict[str, tuple[tuple[int, int], int]] = {
    # (max_width, max_height), webp_quality
    "view": ((1600, 4096), 82),
    "thumb": ((480, 1200), 75),
}

_cache_lock = threading.Lock()


def default_image_cache_dir() -> Path:
    return Path(tempfile.gettempdir()) / "accounts-library-img-cache"


def _evict_if_needed(cache_dir: Path, max_bytes: int) -> None:
    try:
        entries: list[tuple[float, int, Path]] = []
        total = 0
        for p in cache_dir.iterdir():
            if not p.is_file() or not p.name.endswith(".webp"):
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            entries.append((st.st_mtime, st.st_size, p))
            total += st.st_size
        if total <= max_bytes:
            return
        entries.sort(key=lambda item: item[0])
        for _mtime, size, path in entries:
            if total <= max_bytes:
                break
            try:
                path.unlink(missing_ok=True)
                total -= size
            except OSError:
                continue
    except OSError:
        return


def _encode_webp(payload: bytes, variant: str) -> bytes | None:
    max_size, quality = _VARIANT_SPECS[variant]
    try:
        with Image.open(io.BytesIO(payload)) as raw_im:
            if getattr(raw_im, "is_animated", False):
                return None
            if raw_im.width * raw_im.height > _MAX_IMAGE_AREA:
                return None
            im = ImageOps.exif_transpose(raw_im)
            if im.width > max_size[0] or im.height > max_size[1]:
                im = im.copy()
                im.thumbnail(max_size, Image.Resampling.LANCZOS)
            if im.mode not in ("RGB", "RGBA"):
                im = im.convert("RGBA" if "A" in im.getbands() else "RGB")
            buf = io.BytesIO()
            im.save(buf, format="WEBP", quality=quality, method=4)
            out = buf.getvalue()
            if not out or len(out) >= len(payload):
                return None
            return out
    except Exception as exc:
        log.debug("WebP variant %s skipped: %s", variant, exc)
        return None


def render_image_variant(
    payload: bytes,
    source_sha256: str,
    mime: str,
    variant: str,
    *,
    cache_dir: Path | None = None,
    max_cache_bytes: int = DEFAULT_CACHE_MAX_BYTES,
) -> bytes | None:
    """Return cached or freshly encoded WebP bytes for ``variant``, or None to serve original."""
    if variant not in VALID_IMAGE_VARIANTS or mime not in _TRANSCODE_MIMES:
        return None

    target_dir = cache_dir if cache_dir is not None else default_image_cache_dir()
    cache_path: Path | None = None
    if _SHA256_RE.fullmatch(source_sha256):
        cache_path = target_dir / f"{source_sha256}_{variant}.webp"
        try:
            if cache_path.is_file():
                data = cache_path.read_bytes()
                if data:
                    try:
                        os.utime(cache_path, None)
                    except OSError:
                        pass
                    return data
        except OSError:
            pass

    encoded = _encode_webp(payload, variant)
    if encoded is None:
        return None

    if cache_path is not None and max_cache_bytes > 0:
        with _cache_lock:
            try:
                target_dir.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".webp", dir=target_dir)
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(encoded)
                    os.replace(tmp_name, cache_path)
                except Exception:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                    raise
                _evict_if_needed(target_dir, max_cache_bytes)
            except OSError as exc:
                log.debug("Image variant cache write skipped: %s", exc)
    return encoded
