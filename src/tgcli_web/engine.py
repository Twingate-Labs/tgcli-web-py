"""What the console does, as calls into the CLI's own code. Nothing here talks to the API by itself.

Restore and import are additive: neither ``--prune`` nor ``--sync`` is offered, so nothing is deleted or removed.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import secrets
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from tgcli.backup import BackupError, collect, write_backup
from tgcli.backup_diff import load_backup
from tgcli.importer.apply import DRY_RUN_STATUS, apply_plan, write_count
from tgcli.importer.load import load
from tgcli.importer.notices import not_carried_over
from tgcli.importer.plan import BLOCKED, CREATE, UPDATE, build_plan as build_import_plan
from tgcli.importer.report import write_report
from tgcli.importer.state import fetch_state
from tgcli.queries.backup import ENTITIES
from tgcli.restore import build_plan as build_restore_plan
from tgcli.restore import loosening, read_keys

Progress = Callable[[str], None]
ENTITY_LABELS = {entity.key: entity.label for entity in ENTITIES}
WRITES_PER_MINUTE = 20  # the API's usual write limit
FAILED = ("error", "blocked", "not-run")


class Refused(Exception):
    """Something the console will not do; the message is shown to the user."""


@dataclasses.dataclass
class Plan:
    mode: str  # "restore" | "import"
    rows: list
    notes: list  # sentences the user should read before applying
    notices: tuple = ()  # what an import cannot carry over
    blocker: str = ""  # why it cannot be applied, if it cannot

    @property
    def writes(self) -> int:
        return write_count(self.rows)

    def fingerprint(self) -> str:
        """Changes when what would be written changes, so that only the plan the user saw is ever applied."""
        planned = sorted(
            json.dumps(_plain(row), sort_keys=True, default=str)
            for row in self.rows if row.action in (CREATE, UPDATE, BLOCKED)
        )
        return hashlib.sha256("\n".join(planned).encode()).hexdigest()


def _plain(value: Any) -> Any:
    """A row as JSON types, without what applying it fills in, and with list order ignored."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: _plain(getattr(value, f.name))
            for f in dataclasses.fields(value) if f.name not in ("status", "error", "id", "spec")
        }
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return sorted((_plain(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True, default=str))
    return value


# ---------------------------------------------------------------- reading


def browse(client: Any, key: str, progress: Progress) -> dict:
    if key not in ENTITY_LABELS:
        raise Refused("There is nothing of that type to show.")
    collected = collect(client, progress=progress, keys=frozenset({key}))
    return {"label": ENTITY_LABELS[key], "items": collected.items.get(key, []), "problems": collected.problems}


def backup(client: Any, tenant: str, folder: Path, progress: Progress) -> dict:
    """Write a backup exactly as ``tgcli backup`` does, plus a zip of it for the browser to download."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = folder / f"twingate-backup-{tenant}-{stamp}-{secrets.token_hex(3)}"
    result = write_backup(collect(client, progress=progress), target, session="web", tenant=tenant)
    return {
        "zip": zip_folder(result.path),
        "counts": {ENTITY_LABELS[k]: v for k, v in result.counts.items()},
        "problems": result.problems,
    }


def zip_folder(folder: Path) -> Path:
    archive = folder.with_name(folder.name + ".zip")
    descriptor = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle, zipfile.ZipFile(handle, "w", zipfile.ZIP_DEFLATED) as out:
        for file in sorted(folder.iterdir()):
            out.write(file, f"{folder.name}/{file.name}")
    return archive


# ---------------------------------------------------------------- planning


def plan_restore(client: Any, tenant: str, source: Path, progress: Progress, collected: Any = None) -> Plan:
    """Put this tenant back the way its own backup says it was."""
    saved = load_backup(source)
    if saved.tenant != tenant:
        raise Refused(
            f"This backup is of '{saved.tenant}' but you are connected to '{tenant}'. "
            "Restore only repairs the tenant a backup came from; to copy to another tenant, use Import."
        )
    if collected is None:
        collected = collect(client, progress=progress, keys=read_keys(saved))
    planned = build_restore_plan(saved, collected.items)
    notes = [f"Backup of {saved.tenant}, made {saved.created}."]
    notes += list(saved.warnings)
    notes += [f"Could not read everything: {problem}" for problem in collected.problems[:10]]
    looser = loosening(planned.rows)
    if looser:
        notes.append(f"Applying this makes access LESS strict: {looser}.")
    after = [f"{count} {label}" for label, count in planned.created_after.items() if count]
    if after:
        notes.append(f"Created since the backup and left alone: {', '.join(after)}.")
    notes += [f"Not touched: {sentence}." for sentence in planned.left_alone]
    if planned.not_compared:
        notes.append(f"Not compared: {'; '.join(planned.not_compared)}.")
    blocker = ""
    if saved.changed_files:
        blocker = "The backup's files have been changed since it was made, so it will not be restored from."
    return Plan("restore", planned.rows, notes, blocker=blocker)


def plan_import(client: Any, tenant: str, source: Path, progress: Progress) -> Plan:
    """Copy a backup of another tenant (or CSV/JSON files) into this one, adding what is missing."""
    manifest = source / "manifest.json"
    if manifest.is_file():
        origin = load_backup(source).tenant
        if origin == tenant:
            raise Refused("This backup is of the tenant you are connected to. Use Restore to repair it.")
    specs = load(source)
    state = fetch_state(client, specs, progress=progress)
    rows = build_import_plan(specs, state, False, False, None)
    notes = [
        f"Read {', '.join(specs.files)}.",
        "Objects that already exist are kept as they are; missing members and access are added to them.",
    ]
    return Plan("import", rows, notes, tuple(not_carried_over(specs, rows, None)))


# ---------------------------------------------------------------- applying


def apply(client: Any, tenant: str, seen: Plan, source: Path, folder: Path, progress: Progress) -> tuple[Plan, dict]:
    """Plan again from the tenant as it is now and apply that, only if it still matches what the user was shown."""
    if seen.blocker:
        raise Refused(seen.blocker)
    collected = None
    if seen.mode == "restore":
        collected = collect(client, progress=progress)  # everything: it is also the safety snapshot
        if collected.problems:
            raise Refused("The tenant could not be read completely, so nothing was changed. Try again in a minute.")
        plan = plan_restore(client, tenant, source, progress, collected)
    else:
        plan = plan_import(client, tenant, source, progress)
    if plan.fingerprint() != seen.fingerprint():
        raise Refused("The tenant has changed since the preview, so nothing was changed. Preview again and check it.")

    extra: dict = {}
    if collected is not None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = folder / f"twingate-prerestore-{tenant}-{stamp}-{secrets.token_hex(3)}"
        try:
            snapshot = write_backup(collected, target, session="web", tenant=tenant)
        except BackupError as exc:
            raise Refused(f"The safety snapshot could not be written, so nothing was changed: {exc}") from exc
        extra["snapshot"] = zip_folder(snapshot.path)

    total = sum(1 for row in plan.rows if row.action in (CREATE, UPDATE))
    done = 0

    def report_row(row: Any) -> None:
        nonlocal done
        done += 1
        progress(f"{done} of {total}: {row.status} {row.kind} {row.name}")

    apply_plan(client, plan.rows, progress=report_row)
    return plan, extra


def mark_dry_run(plan: Plan) -> None:
    for row in plan.rows:
        row.status = DRY_RUN_STATUS[row.action]


def describe(plan: Plan) -> dict:
    """The plan or its outcome, for the browser. Rows that already match are only counted."""
    counts: dict[str, int] = {}
    for row in plan.rows:
        counts[row.status] = counts.get(row.status, 0) + 1
    return {
        "mode": plan.mode,
        "rows": [
            {
                "kind": row.kind, "name": row.name, "status": row.status,
                "detail": row.error or row.detail, "warnings": list(row.warnings),
            }
            for row in plan.rows if row.status != "exists"
        ],
        "counts": counts,
        "notes": plan.notes,
        "notCarried": [{"what": n.what, "detail": n.detail} for n in plan.notices],
        "writes": plan.writes,
        "minutes": plan.writes // WRITES_PER_MINUTE,
        "blocker": plan.blocker,
        "failed": sum(1 for row in plan.rows if row.status in FAILED),
    }


def save_report(plan: Plan, folder: Path) -> Path:
    path = folder / f"{plan.mode}-report-{secrets.token_hex(6)}.csv"
    write_report(path, plan.rows, plan.notices)
    os.chmod(path, 0o600)
    return path
