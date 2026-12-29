import csv
import io
import zipfile

import pytest
from conftest import FakeTenant, finish, make_zip, seeded, upload

from tgcli_web import uploads


def backup_zip(client, connection):
    job = finish(client, client.post("/api/backup", json={"connection": connection}))
    assert job["status"] == "done", job["error"]
    assert job["result"]["problems"] == []
    return client.get(job["result"]["zip"]).content


def test_browse(client, connect):
    connection = connect(seeded())
    job = finish(client, client.post("/api/browse", json={"connection": connection, "entity": "groups"}))
    assert [g["name"] for g in job["result"]["items"]] == ["Engineers"]


def test_browse_refuses_an_unknown_type(client, connect):
    connection = connect(seeded())
    job = finish(client, client.post("/api/browse", json={"connection": connection, "entity": "secrets"}))
    assert job["status"] == "error"


def test_backup_is_the_cli_format(client, connect):
    fake = seeded()
    data = backup_zip(client, connect(fake))
    names = [n.split("/")[-1] for n in zipfile.ZipFile(io.BytesIO(data)).namelist()]
    assert "manifest.json" in names and "groups.json" in names
    assert fake.writes == []


def test_restore_previews_then_applies_exactly_that(client, connect):
    fake = seeded()
    connection = connect(fake)
    saved = backup_zip(client, connection)
    fake.items["groups"][0]["name"] = "Renamed by mistake"

    preview = finish(client, upload(client, "restore", connection, saved))
    assert preview["status"] == "done", preview["error"]
    result = preview["result"]
    assert [(r["kind"], r["status"]) for r in result["rows"]] == [("group", "would-update")]
    assert result["writes"] >= 1 and fake.writes == []

    wrong = client.post(f"/api/plans/{result['plan']}/apply", json={"confirm": "other"})
    assert wrong.status_code == 400 and fake.writes == []

    applied = finish(client, client.post(f"/api/plans/{result['plan']}/apply", json={"confirm": "acme"}))
    assert applied["status"] == "done", applied["error"]
    assert applied["result"]["failed"] == 0
    assert [name for name, _ in fake.writes] == ["groupUpdate"]
    assert fake.writes[0][1]["name"] == "Engineers"
    snapshot = client.get(applied["result"]["snapshot"]).content
    assert b"PK" == snapshot[:2]
    report = client.get(applied["result"]["report"]).text
    assert next(csv.reader(io.StringIO(report)))[:3] == ["kind", "name", "status"]

    again = client.post(f"/api/plans/{result['plan']}/apply", json={"confirm": "acme"})
    assert again.status_code == 404 and len(fake.writes) == 1


def test_restore_of_an_unchanged_tenant_has_nothing_to_do(client, connect):
    connection = connect(seeded())
    preview = finish(client, upload(client, "restore", connection, backup_zip(client, connection)))
    assert preview["result"]["writes"] == 0 and preview["result"]["rows"] == []


def test_apply_is_refused_when_the_tenant_changed_after_the_preview(client, connect):
    fake = seeded()
    connection = connect(fake)
    saved = backup_zip(client, connection)
    fake.items["groups"][0]["name"] = "Renamed"
    plan = finish(client, upload(client, "restore", connection, saved))["result"]["plan"]
    fake.items["remote_networks"][0]["name"] = "Also renamed"

    applied = finish(client, client.post(f"/api/plans/{plan}/apply", json={"confirm": "acme"}))
    assert applied["status"] == "error" and "changed since the preview" in applied["error"]
    assert fake.writes == []


def test_restore_refuses_another_tenants_backup(client, connect):
    saved = backup_zip(client, connect(seeded("acme")))
    other = FakeTenant("globex")
    job = finish(client, upload(client, "restore", connect(other), saved))
    assert job["status"] == "error" and "acme" in job["error"] and other.writes == []


def test_restore_will_not_apply_an_edited_backup(client, connect):
    fake = seeded()
    connection = connect(fake)
    source = zipfile.ZipFile(io.BytesIO(backup_zip(client, connection)))
    files = {n: source.read(n) for n in source.namelist()}
    name = next(n for n in files if n.endswith("groups.json"))
    files[name] = files[name].replace(b"Engineers", b"Attackers")

    preview = finish(client, upload(client, "restore", connection, make_zip(files)))["result"]
    assert preview["blocker"]
    applied = finish(client, client.post(f"/api/plans/{preview['plan']}/apply", json={"confirm": "acme"}))
    assert applied["status"] == "error" and fake.writes == []


def test_import_into_another_tenant_only_adds(client, connect):
    saved = backup_zip(client, connect(seeded("acme")))
    other = FakeTenant("globex")
    connection = connect(other)

    preview = finish(client, upload(client, "import", connection, saved))
    assert preview["status"] == "done", preview["error"]
    result = preview["result"]
    assert sorted((r["kind"], r["status"]) for r in result["rows"]) == [("group", "would-create"), ("remote network", "would-create")]
    assert other.writes == []

    applied = finish(client, client.post(f"/api/plans/{result['plan']}/apply", json={"confirm": "globex"}))
    assert applied["status"] == "done", applied["error"]
    assert sorted(name for name, _ in other.writes) == ["groupCreate", "remoteNetworkCreate"]
    assert not any(word in name for name, _ in other.writes for word in ("Delete", "Remove"))


def test_import_refuses_the_backups_own_tenant(client, connect):
    connection = connect(seeded())
    job = finish(client, upload(client, "import", connection, backup_zip(client, connection)))
    assert job["status"] == "error" and "Restore" in job["error"]


def test_uploads_do_not_pile_up(client, connect, tmp_path):
    connection = connect(seeded())
    saved = backup_zip(client, connection)
    for data in (saved, make_zip({"manifest.json": "not json"})):
        finish(client, upload(client, "restore", connect(FakeTenant("globex")), data))
    assert list((tmp_path / "data").glob("upload-*")) == []
    preview = finish(client, upload(client, "restore", connection, saved))["result"]
    client.delete(f"/api/connections/{connection}")
    assert list((tmp_path / "data").glob("upload-*")) == []
    assert client.post(f"/api/plans/{preview['plan']}/apply", json={"confirm": "acme"}).status_code == 404


@pytest.mark.parametrize("data", [b"not a zip", make_zip({"notes.txt": "x"}),
                                  make_zip({"a/manifest.json": "{}", "b/manifest.json": "{}"})])
def test_bad_uploads_are_explained(client, connect, data, tmp_path):
    response = upload(client, "restore", connect(seeded()), data)
    assert response.status_code == 400 and response.json()["error"]
    assert list((tmp_path / "data").glob("upload-*")) == []


def test_an_archive_cannot_write_outside_its_folder(tmp_path):
    into = tmp_path / "in"
    into.mkdir()
    data = make_zip({"../../groups.json": "[]", "/etc/users.json": "[]", "../evil.sh": "x"})
    with pytest.raises(uploads.UploadError):  # two different folders
        uploads.unpack(data, into)
    assert uploads.unpack(make_zip({"../../groups.json": "[]"}), into) == ["groups.json"]
    assert [p.name for p in tmp_path.rglob("*") if p.is_file()] == ["groups.json"]


def test_unpacked_size_is_limited(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_UNPACKED_BYTES", 100)
    with pytest.raises(uploads.UploadError):
        uploads.unpack(make_zip({"groups.json": "x" * 50, "users.json": "x" * 60}), tmp_path)


def test_an_oversized_upload_is_refused(client, connect, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_UPLOAD_BYTES", 100)
    assert upload(client, "restore", connect(seeded()), b"x" * 1000).status_code == 413
