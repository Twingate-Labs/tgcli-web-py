"""Unpack an uploaded .zip safely: only files the CLI knows, never a path from the archive."""

from __future__ import annotations

import io
import os
import posixpath
import zipfile
from pathlib import Path

from tgcli.backup import MANIFEST_FILE
from tgcli.importer.load import KINDS
from tgcli.queries.backup import ENTITIES

ALLOWED = frozenset(
    {MANIFEST_FILE}
    | {entity.file for entity in ENTITIES}
    | {f"{kind}.{extension}" for kind in KINDS for extension in ("json", "csv")}
)
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_UNPACKED_BYTES = 200 * 1024 * 1024
MAX_ENTRIES = 1000


class UploadError(Exception):
    pass


def unpack(data: bytes, into: Path) -> list[str]:
    """Write the recognised files of one folder of the zip into ``into`` (which must exist). Returns their names."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise UploadError("That is not a .zip file. Zip the backup folder and upload the zip.") from exc
    with archive:
        entries = archive.infolist()
        if len(entries) > MAX_ENTRIES:
            raise UploadError("That zip holds too many files to be a backup.")
        folders: dict[str, dict[str, zipfile.ZipInfo]] = {}
        for info in entries:
            folder, name = posixpath.split(info.filename)
            if info.is_dir() or folder.startswith("__MACOSX") or name not in ALLOWED:
                continue
            folders.setdefault(folder, {})[name] = info
        with_manifest = [f for f, files in folders.items() if MANIFEST_FILE in files]
        candidates = with_manifest or list(folders)
        if not candidates:
            raise UploadError("No backup or import files were found in that zip.")
        if len(candidates) > 1:
            raise UploadError("That zip holds more than one backup. Upload one at a time.")
        files = folders[candidates[0]]
        remaining = MAX_UNPACKED_BYTES
        for name, info in files.items():
            try:
                with archive.open(info) as source:
                    content = source.read(remaining + 1)
            except (RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
                raise UploadError(f"{name} could not be read from the zip (is it password protected?).") from exc
            if len(content) > remaining:
                raise UploadError("The files in that zip are too large.")
            remaining -= len(content)
            # ``name`` is one of ALLOWED, so it cannot point outside ``into``.
            descriptor = os.open(into / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as target:
                target.write(content)
    return sorted(files)
