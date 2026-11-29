"""Source-code archives for static analysis: validated on upload, extracted defensively, deleted after the scan."""
from __future__ import annotations

import os
import re
import shutil
import stat
import tempfile
import uuid
import zipfile
from pathlib import Path

MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 300 * 1024 * 1024
MAX_FILES = 20_000
MAX_RATIO = 200          # uncompressed / compressed, per member (zip-bomb guard)
_ID = re.compile(r"^[0-9a-f]{32}$")


class ArchiveError(ValueError):
    pass


def upload_dir() -> Path:
    d = Path(os.environ.get("UPLOAD_DIR") or (Path(__file__).resolve().parents[2] / "data" / "uploads"))
    d.mkdir(parents=True, exist_ok=True)
    return d


def _path(org_id, upload_id: str) -> Path:
    if not _ID.match(upload_id):
        raise ArchiveError("Invalid upload id")
    return upload_dir() / str(org_id) / f"{upload_id}.zip"


def validate_zip(path: Path) -> dict:
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise ArchiveError("The file is not a valid zip archive") from None
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise ArchiveError(f"The archive has more than {MAX_FILES} entries")
        total = 0
        for i in infos:
            name = i.filename
            if name.startswith(("/", "\\")) or ".." in Path(name.replace("\\", "/")).parts or re.match(r"^[A-Za-z]:", name):
                raise ArchiveError("The archive contains unsafe paths")
            if stat.S_ISLNK(i.external_attr >> 16):
                raise ArchiveError("The archive contains symbolic links")
            if i.flag_bits & 0x1:
                raise ArchiveError("Encrypted archives are not supported")
            total += i.file_size
            if i.file_size > 1_000_000 and i.compress_size and i.file_size / i.compress_size > MAX_RATIO:
                raise ArchiveError("The archive looks like a decompression bomb")
        if total > MAX_UNCOMPRESSED_BYTES:
            raise ArchiveError("The archive is too large when extracted")
        return {"files": len([i for i in infos if not i.is_dir()]), "uncompressed_bytes": total}


def save_upload(org_id, stream) -> tuple[str, dict]:
    upload_id = uuid.uuid4().hex
    dest = _path(org_id, upload_id)
    dest.parent.mkdir(parents=True, exist_ok=True)
    size = 0
    with open(dest, "wb") as out:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            if size > MAX_ARCHIVE_BYTES:
                out.close(); dest.unlink(missing_ok=True)
                raise ArchiveError(f"The archive is larger than {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB")
            out.write(chunk)
    try:
        info = validate_zip(dest)
    except ArchiveError:
        dest.unlink(missing_ok=True)
        raise
    os.chmod(dest, 0o600)
    return upload_id, {**info, "bytes": size}


def exists(org_id, upload_id: str) -> bool:
    try:
        return _path(org_id, upload_id).is_file()
    except ArchiveError:
        return False


def extract(org_id, upload_id: str) -> str:
    """Extract into a fresh temp directory and return it. The caller must remove it with discard()."""
    src = _path(org_id, upload_id)
    validate_zip(src)
    dest = tempfile.mkdtemp(prefix="bheeshma-src-")
    root = Path(dest).resolve()
    try:
        with zipfile.ZipFile(src) as zf:
            for i in zf.infolist():
                target = (root / i.filename).resolve()
                if root not in target.parents and target != root:
                    raise ArchiveError("The archive contains unsafe paths")
                if i.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(i) as r, open(target, "wb") as w:
                    shutil.copyfileobj(r, w)
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return dest


def discard(dest: str | None) -> None:
    if dest:
        shutil.rmtree(dest, ignore_errors=True)


def delete_upload(org_id, upload_id: str) -> None:
    try:
        _path(org_id, upload_id).unlink(missing_ok=True)
    except ArchiveError:
        pass
