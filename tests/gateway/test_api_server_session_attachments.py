"""Security and contract tests for session-scoped API-server attachments.

Covers the ADR's validation pyramid for the Hermes-owned half: unit-level
sanitization/MIME/limit behavior, and API-integration behavior for auth,
exact-session isolation, traversal/symlink refusal, atomic all-or-nothing
batches, cleanup, chat referencing, and download headers.
"""

import asyncio
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from aiohttp import FormData, web
from aiohttp.test_utils import TestClient, TestServer

from gateway.config import PlatformConfig
from gateway.platforms import session_attachments as sa
from gateway.platforms.api_server import APIServerAdapter
from hermes_state import SessionDB

# --- sample payloads with real magic bytes ---------------------------------

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 32
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x11" * 32
WEBP = b"RIFF" + (64).to_bytes(4, "little") + b"WEBP" + b"VP8 " + b"\x22" * 32
PDF = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n%%EOF\n"
TXT = b"plain text attachment body\n"
MD = b"# Heading\n\nmarkdown body\n"
GZIP = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xff\xfe\xfd\xfc"


# --- fixtures ---------------------------------------------------------------


@pytest.fixture
def session_db(tmp_path):
    db = SessionDB(tmp_path / "state.db")
    try:
        yield db
    finally:
        close = getattr(db, "close", None)
        if callable(close):
            close()


@pytest.fixture
def store(tmp_path):
    home = tmp_path / "profile-home"
    home.mkdir()
    st = sa.SessionAttachmentStore(home)
    try:
        yield st
    finally:
        st.close()


@pytest.fixture
def adapter(session_db, store):
    a = APIServerAdapter(PlatformConfig(enabled=True))
    a._session_db = session_db
    a._attachment_store = store
    a._run_agent = AsyncMock(return_value=({"final_response": "ok"}, {}))
    return a


@pytest.fixture
def auth_adapter(session_db, store):
    a = APIServerAdapter(PlatformConfig(enabled=True, extra={"key": "sk-test-attachments"}))
    a._session_db = session_db
    a._attachment_store = store
    a._run_agent = AsyncMock(return_value=({"final_response": "ok"}, {}))
    return a


def _app(adapter: APIServerAdapter) -> web.Application:
    app = web.Application(client_max_size=sa.MAX_UPLOAD_REQUEST_BYTES)
    for method, path, handler in adapter._http_route_table():
        app.router.add_route(method, path, handler)
    return app


async def _mk_session(cli, session_id: str) -> None:
    resp = await cli.post("/api/sessions", json={"id": session_id, "source": "api_server"})
    assert resp.status == 201, await resp.text()


def _form(files):
    """files: list of (field, filename, content_type|None, bytes)."""
    form = FormData()
    for field, filename, ctype, payload in files:
        kwargs = {"filename": filename}
        if ctype is not None:
            kwargs["content_type"] = ctype
        form.add_field(field, payload, **kwargs)
    return form


async def _upload(cli, session_id, files):
    return await cli.post(f"/api/sessions/{session_id}/attachments", data=_form(files))


def _raw_multipart(parts) -> tuple[bytes, dict]:
    """Build a multipart body byte-for-byte.

    aiohttp's FormData percent-encodes filenames and downgrades all-simple
    forms to urlencoded, so it cannot express a hostile literal filename or a
    file-free multipart body.  A raw body can.

    parts: list of (field, filename|None, content_type|None, bytes).
    """
    boundary = "----drydockboundary9f2c"
    chunks = []
    for field, filename, ctype, payload in parts:
        disposition = f'form-data; name="{field}"'
        if filename is not None:
            disposition += f'; filename="{filename}"'
        header = f"--{boundary}\r\nContent-Disposition: {disposition}\r\n"
        if ctype is not None:
            header += f"Content-Type: {ctype}\r\n"
        header += "\r\n"
        chunks.append(header.encode("utf-8") + payload + b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), {
        "Content-Type": f"multipart/form-data; boundary={boundary}"
    }


def _disk_files(store) -> list[Path]:
    return [p for p in store.root.rglob("*") if p.is_file()]


# ===========================================================================
# Unit: sanitization, session dir safety, MIME sniffing
# ===========================================================================


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("../../../../etc/passwd", "passwd"),
        ("..\\..\\windows\\system32\\cmd.exe", "cmd.exe"),
        ("/etc/shadow", "shadow"),
        ("C:\\Users\\x\\secret.txt", "secret.txt"),
        ("..", "file"),
        (".", "file"),
        ("", "file"),
        (None, "file"),
        (".bashrc", "bashrc"),
        ("re\x00port\n.md", "re_port_.md"),
        ("plain.md", "plain.md"),
    ],
)
def test_sanitize_attachment_name_strips_every_path_vector(raw, expected):
    assert sa.sanitize_attachment_name(raw) == expected


def test_sanitize_attachment_name_bounds_length_and_keeps_extension():
    name = sa.sanitize_attachment_name("a" * 400 + ".png")
    assert len(name) <= 128
    assert name.endswith(".png")


@pytest.mark.parametrize(
    "session_id",
    ["../../escape", "a/b", "..", ".", "", "x" * 500, "sess\x00id", "sess:id"],
)
def test_safe_session_dirname_never_returns_a_traversal_component(session_id):
    component = sa.safe_session_dirname(session_id)
    assert component not in {".", ".."}
    assert "/" not in component and "\\" not in component
    assert component.startswith("h_")


def test_safe_session_dirname_keeps_ordinary_ids_readable():
    assert sa.safe_session_dirname("api_1786670000_abcd1234") == "api_1786670000_abcd1234"


@pytest.mark.parametrize(
    "payload,expected",
    [
        (PNG, "image/png"),
        (JPEG, "image/jpeg"),
        (WEBP, "image/webp"),
        (PDF, "application/pdf"),
        (TXT, "text"),
    ],
)
def test_sniff_content_family_matches_magic_bytes(payload, expected):
    assert sa.sniff_content_family(payload) == expected


def test_attachment_id_shape_is_opaque_and_validated():
    att_id = sa.new_attachment_id()
    assert sa.is_attachment_id(att_id)
    assert att_id.startswith("att_") and len(att_id) == 36
    for bad in ["", "att_", "att_zzzz", "../etc", "att_" + "0" * 31, None, 5]:
        assert not sa.is_attachment_id(bad)


def test_staged_abort_leaves_no_bytes_behind(store):
    staged = store.stage("s1", filename="x.txt", declared_mime="text/plain")
    staged.write(b"partial")
    staged.abort()
    assert _disk_files(store) == []


def test_staged_write_enforces_the_per_file_cap_before_finalize(store):
    staged = store.stage("s1", filename="big.pdf", declared_mime="application/pdf")
    with pytest.raises(sa.AttachmentError) as exc:
        staged.write(b"%PDF-" + b"0" * sa.MAX_ATTACHMENT_BYTES)
    assert exc.value.code == "attachment_too_large"
    assert exc.value.status == 413
    staged.abort()


# ===========================================================================
# API: authentication
# ===========================================================================


@pytest.mark.asyncio
async def test_every_attachment_route_rejects_a_missing_credential(auth_adapter, store):
    async with TestClient(TestServer(_app(auth_adapter))) as cli:
        headers = {"Authorization": "Bearer sk-test-attachments"}
        resp = await cli.post(
            "/api/sessions", json={"id": "s-auth"}, headers=headers
        )
        assert resp.status == 201

        unauth = [
            await cli.post("/api/sessions/s-auth/attachments", data=_form([("f", "a.txt", "text/plain", TXT)])),
            await cli.get("/api/sessions/s-auth/attachments"),
            await cli.get(f"/api/sessions/s-auth/attachments/{sa.new_attachment_id()}/content"),
            await cli.delete(f"/api/sessions/s-auth/attachments/{sa.new_attachment_id()}"),
        ]
        assert [r.status for r in unauth] == [401, 401, 401, 401]

        # And a wrong bearer is rejected the same way.
        bad = await cli.get(
            "/api/sessions/s-auth/attachments", headers={"Authorization": "Bearer wrong"}
        )
        assert bad.status == 401
        assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_authenticated_upload_succeeds_with_the_right_credential(auth_adapter):
    async with TestClient(TestServer(_app(auth_adapter))) as cli:
        headers = {"Authorization": "Bearer sk-test-attachments"}
        await cli.post("/api/sessions", json={"id": "s-auth"}, headers=headers)
        resp = await cli.post(
            "/api/sessions/s-auth/attachments",
            data=_form([("f", "a.txt", "text/plain", TXT)]),
            headers=headers,
        )
        assert resp.status == 201, await resp.text()


# ===========================================================================
# API: happy path + every allowed type
# ===========================================================================


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "filename,ctype,payload,expected_mime,expected_kind",
    [
        ("p.png", "image/png", PNG, "image/png", "image"),
        ("j.jpg", "image/jpeg", JPEG, "image/jpeg", "image"),
        ("w.webp", "image/webp", WEBP, "image/webp", "image"),
        ("d.pdf", "application/pdf", PDF, "application/pdf", "document"),
        ("t.txt", "text/plain", TXT, "text/plain", "text"),
        ("m.md", "text/markdown", MD, "text/markdown", "text"),
    ],
)
async def test_each_allowed_type_uploads_and_round_trips(
    adapter, store, filename, ctype, payload, expected_mime, expected_kind
):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", filename, ctype, payload)])
        assert resp.status == 201, await resp.text()
        body = await resp.json()
        assert body["object"] == "hermes.attachment.list"
        (meta,) = body["data"]
        assert meta["mime_type"] == expected_mime
        assert meta["kind"] == expected_kind
        assert meta["size"] == len(payload)
        assert meta["session_id"] == "s1"
        assert sa.is_attachment_id(meta["id"])

        got = await cli.get(f"/api/sessions/s1/attachments/{meta['id']}/content")
        assert got.status == 200
        assert await got.read() == payload


@pytest.mark.asyncio
async def test_upload_response_never_exposes_a_filesystem_path(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "t.txt", "text/plain", TXT)])
        raw = await resp.text()
        listed = await (await cli.get("/api/sessions/s1/attachments")).text()

    for text in (raw, listed):
        assert str(store.root) not in text
        assert str(store.home) not in text
        assert "rel_path" not in text
        assert "/attachments/" not in json.dumps(json.loads(text)["data"])


@pytest.mark.asyncio
async def test_markdown_extension_infers_type_when_none_is_declared(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "notes.md", None, MD)])
        assert resp.status == 201, await resp.text()
        (meta,) = (await resp.json())["data"]
        assert meta["mime_type"] == "text/markdown"


@pytest.mark.asyncio
async def test_five_files_are_accepted_and_a_sixth_is_refused(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        five = [("files", f"f{i}.txt", "text/plain", TXT) for i in range(5)]
        ok = await _upload(cli, "s1", five)
        assert ok.status == 201
        assert len((await ok.json())["data"]) == 5

        six = [("files", f"g{i}.txt", "text/plain", TXT) for i in range(6)]
        refused = await _upload(cli, "s1", six)
        assert refused.status == 400
        assert (await refused.json())["error"]["code"] == "too_many_attachments"
        # The refused batch left nothing behind — only the first five remain.
        assert len(_disk_files(store)) == 5


# ===========================================================================
# API: size boundary
# ===========================================================================


@pytest.mark.asyncio
async def test_a_file_at_exactly_the_ten_mib_cap_is_accepted(adapter):
    """Guards the streaming path: the app-wide client_max_size (10 MB decimal)
    is smaller than the 10 MiB per-file cap, so a buffering read would 413."""
    payload = PDF + b"0" * (sa.MAX_ATTACHMENT_BYTES - len(PDF))
    assert len(payload) == sa.MAX_ATTACHMENT_BYTES
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "big.pdf", "application/pdf", payload)])
        assert resp.status == 201, await resp.text()
        (meta,) = (await resp.json())["data"]
        assert meta["size"] == sa.MAX_ATTACHMENT_BYTES


@pytest.mark.asyncio
async def test_one_byte_over_the_cap_is_refused_and_stores_nothing(adapter, store):
    payload = PDF + b"0" * (sa.MAX_ATTACHMENT_BYTES - len(PDF) + 1)
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "big.pdf", "application/pdf", payload)])
        assert resp.status == 413
        assert (await resp.json())["error"]["code"] == "attachment_too_large"
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_empty_file_is_refused(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "empty.txt", "text/plain", b"")])
        assert resp.status == 422
        assert (await resp.json())["error"]["code"] == "attachment_invalid"
    assert _disk_files(store) == []


# ===========================================================================
# API: MIME allowlist and content/claim agreement
# ===========================================================================


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "filename,ctype,payload,status,code",
    [
        # Declared type outside the allowlist.
        ("a.zip", "application/zip", GZIP, 415, "unsupported_attachment_type"),
        ("a.svg", "image/svg+xml", b"<svg/>", 415, "unsupported_attachment_type"),
        ("a.html", "text/html", b"<html></html>", 415, "unsupported_attachment_type"),
        # Allowlisted claim, but the bytes are a different (allowlisted) type.
        ("a.png", "image/png", PDF, 422, "attachment_invalid"),
        ("a.pdf", "application/pdf", PNG, 422, "attachment_invalid"),
        ("a.png", "image/png", TXT, 422, "attachment_invalid"),
        ("a.txt", "text/plain", PNG, 422, "attachment_invalid"),
        # No recognizable signature and not valid UTF-8 text.
        ("a.bin", None, GZIP, 415, "unsupported_attachment_type"),
        ("a.txt", "text/plain", GZIP, 415, "unsupported_attachment_type"),
    ],
)
async def test_mime_confusion_and_disallowed_types_are_refused(
    adapter, store, filename, ctype, payload, status, code
):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", filename, ctype, payload)])
        assert resp.status == status, await resp.text()
        assert (await resp.json())["error"]["code"] == code
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_nul_bytes_disqualify_a_text_claim(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(
            cli, "s1", [("files", "a.txt", "text/plain", b"hello\x00world")]
        )
        assert resp.status == 415
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_multibyte_utf8_split_across_chunks_still_validates(adapter):
    """A codepoint straddling the read boundary must not be mistaken for
    invalid UTF-8 by the incremental decoder."""
    payload = ("é" * (48 * 1024)).encode("utf-8")
    assert len(payload) > sa._HEAD_SNIFF_BYTES
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "u.txt", "text/plain", payload)])
        assert resp.status == 201, await resp.text()


# ===========================================================================
# API: traversal and symlinks
# ===========================================================================


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "hostile_name,expected",
    [
        ("../../../../../../tmp/pwned.txt", "pwned.txt"),
        # HTTP header quoted-strings treat backslash as an escape, so aiohttp
        # unescapes this before the handler sees it. The result is still a
        # separator-free leaf; the raw-backslash case is covered directly by
        # test_sanitize_attachment_name_strips_every_path_vector.
        ("..\\..\\..\\windows\\pwned.txt", "windowspwned.txt"),
        ("/etc/cron.d/pwned.txt", "pwned.txt"),
        ("....//....//pwned.txt", "pwned.txt"),
    ],
)
async def test_a_literal_traversal_filename_stays_inside_the_store_root(
    adapter, store, tmp_path, hostile_name, expected
):
    """Sent as a raw multipart part so the filename reaches the server verbatim."""
    body, headers = _raw_multipart(
        [("files", hostile_name, "text/plain", TXT)]
    )
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post(
            "/api/sessions/s1/attachments", data=body, headers=headers
        )
        assert resp.status == 201, await resp.text()
        (meta,) = (await resp.json())["data"]
        assert meta["name"] == expected

    root_real = os.path.realpath(store.root)
    files = _disk_files(store)
    assert len(files) == 1
    assert os.path.commonpath([root_real, os.path.realpath(files[0])]) == root_real
    # The only copy anywhere under the test tree is the one inside the store.
    escaped = [
        p
        for p in tmp_path.rglob("*pwned.txt")
        if os.path.realpath(p) != os.path.realpath(files[0])
    ]
    assert escaped == []


@pytest.mark.asyncio
async def test_a_session_id_with_traversal_cannot_escape_the_root(adapter, store):
    """The session component is hashed when it is not obviously safe."""
    async with TestClient(TestServer(_app(adapter))) as cli:
        # Session IDs with separators are refused at creation, so drive the
        # store directly to prove the storage layer is independently safe.
        staged = store.stage("../../evil", filename="x.txt", declared_mime="text/plain")
        staged.write(TXT)
        row = staged.finalize()
    root_real = os.path.realpath(store.root)
    target = os.path.realpath(store.root / row["rel_path"])
    assert os.path.commonpath([root_real, target]) == root_real
    assert ".." not in row["rel_path"]


@pytest.mark.asyncio
async def test_a_symlinked_content_file_is_never_served(adapter, store, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"TOP SECRET")
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "a.txt", "text/plain", TXT)])
        (meta,) = (await resp.json())["data"]

        row = store.get_row("s1", meta["id"])
        on_disk = store.root / row["rel_path"]
        on_disk.unlink()
        on_disk.symlink_to(secret)

        got = await cli.get(f"/api/sessions/s1/attachments/{meta['id']}/content")
        assert got.status == 507
        assert (await got.json())["error"]["code"] == "attachment_storage_failed"
        assert b"TOP SECRET" not in await got.read()


def test_a_symlinked_attachment_directory_is_not_followed_on_delete(store, tmp_path):
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keepme").write_bytes(b"x")

    staged = store.stage("s1", filename="a.txt", declared_mime="text/plain")
    staged.write(TXT)
    row = staged.finalize()
    store.commit_batch([row])

    att_dir = (store.root / row["rel_path"]).parent
    import shutil as _shutil

    _shutil.rmtree(att_dir)
    att_dir.symlink_to(victim, target_is_directory=True)

    store.delete("s1", row["id"])
    # The symlink target must be untouched even though the row is gone.
    assert (victim / "keepme").exists()
    assert store.get_row("s1", row["id"]) is None


# ===========================================================================
# API: exact-session / cross-session isolation
# ===========================================================================


@pytest.mark.asyncio
async def test_upload_to_a_nonexistent_session_is_404(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        resp = await _upload(cli, "no-such-session", [("files", "a.txt", "text/plain", TXT)])
        assert resp.status == 404
        assert (await resp.json())["error"]["code"] == "session_not_found"
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_another_session_cannot_read_delete_or_reference_the_id(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "owner")
        await _mk_session(cli, "intruder")
        resp = await _upload(cli, "owner", [("files", "a.txt", "text/plain", TXT)])
        (meta,) = (await resp.json())["data"]
        att = meta["id"]

        # Not listed under the other session.
        other = await cli.get("/api/sessions/intruder/attachments")
        assert (await other.json())["data"] == []

        # Download, delete, and chat-reference all 404 — existence is not leaked.
        dl = await cli.get(f"/api/sessions/intruder/attachments/{att}/content")
        assert dl.status == 404
        assert (await dl.json())["error"]["code"] == "attachment_not_found"

        rm = await cli.delete(f"/api/sessions/intruder/attachments/{att}")
        assert rm.status == 404
        assert (await rm.json())["error"]["code"] == "attachment_not_found"

        chat = await cli.post(
            "/api/sessions/intruder/chat",
            json={"message": "read it", "attachment_ids": [att]},
        )
        assert chat.status == 404
        assert (await chat.json())["error"]["code"] == "attachment_not_found"

        # The owner still has it — the failed attempts changed nothing.
        still = await cli.get(f"/api/sessions/owner/attachments/{att}/content")
        assert still.status == 200


def test_a_second_profile_home_cannot_see_the_first_stores_rows(store, tmp_path):
    other_home = tmp_path / "other-profile"
    other_home.mkdir()
    other = sa.SessionAttachmentStore(other_home)
    try:
        staged = store.stage("shared-id", filename="a.txt", declared_mime="text/plain")
        staged.write(TXT)
        row = staged.finalize()
        store.commit_batch([row])

        # Same session ID, different profile home → no visibility at all.
        assert other.get_row("shared-id", row["id"]) is None
        assert other.list_for_session("shared-id") == []
        with pytest.raises(sa.AttachmentError) as exc:
            other.resolve_for_turn("shared-id", [row["id"]])
        assert exc.value.code == "attachment_not_found"
    finally:
        other.close()


@pytest.mark.asyncio
async def test_unknown_and_malformed_attachment_ids_are_404_not_500(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        for bad in [sa.new_attachment_id(), "att_notvalid", "..%2f..%2fetc"]:
            resp = await cli.get(f"/api/sessions/s1/attachments/{bad}/content")
            assert resp.status == 404, bad


# ===========================================================================
# API: atomic all-or-nothing batches, cleanup, aborts
# ===========================================================================


@pytest.mark.asyncio
async def test_a_batch_with_one_bad_file_stores_none_of_them(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(
            cli,
            "s1",
            [
                ("files", "good1.txt", "text/plain", TXT),
                ("files", "good2.png", "image/png", PNG),
                ("files", "bad.zip", "application/zip", GZIP),
                ("files", "good3.pdf", "application/pdf", PDF),
            ],
        )
        assert resp.status == 415
        listed = await cli.get("/api/sessions/s1/attachments")
        assert (await listed.json())["data"] == []
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_a_mid_stream_write_failure_cleans_up_and_reports_507(adapter, store, monkeypatch):
    """Simulates an aborted/failed transfer: nothing is left staged on disk."""
    calls = {"n": 0}
    real_write = sa.StagedAttachment.write

    def flaky_write(self, chunk):
        calls["n"] += 1
        if calls["n"] > 1:
            raise OSError("simulated transfer abort")
        return real_write(self, chunk)

    monkeypatch.setattr(sa.StagedAttachment, "write", flaky_write)

    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        big = PDF + b"0" * (256 * 1024)
        resp = await _upload(
            cli,
            "s1",
            [
                ("files", "a.txt", "text/plain", TXT),
                ("files", "b.pdf", "application/pdf", big),
            ],
        )
        assert resp.status == 507
        assert (await resp.json())["error"]["code"] == "attachment_storage_failed"
        listed = await cli.get("/api/sessions/s1/attachments")
        assert (await listed.json())["data"] == []
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_a_metadata_commit_failure_removes_the_written_bytes(adapter, store, monkeypatch):
    def boom(rows):
        raise sa.AttachmentError("attachment_storage_failed", "no db", 507)

    monkeypatch.setattr(store, "commit_batch", boom)
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "a.txt", "text/plain", TXT)])
        assert resp.status == 507
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_a_multipart_body_with_no_files_is_refused(adapter, store):
    body, headers = _raw_multipart([("note", None, None, b"just a field")])
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post("/api/sessions/s1/attachments", data=body, headers=headers)
        assert resp.status == 400
        assert (await resp.json())["error"]["code"] == "no_attachments"
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_non_file_fields_alongside_files_are_ignored_not_stored(adapter, store):
    body, headers = _raw_multipart(
        [
            ("note", None, None, b"ignore me"),
            ("files", "a.txt", "text/plain", TXT),
            ("other", None, None, b"ignore me too"),
        ]
    )
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post("/api/sessions/s1/attachments", data=body, headers=headers)
        assert resp.status == 201, await resp.text()
        assert len((await resp.json())["data"]) == 1
    assert len(_disk_files(store)) == 1


@pytest.mark.asyncio
async def test_a_flood_of_non_file_parts_is_bounded(adapter, store):
    body, headers = _raw_multipart(
        [(f"f{i}", None, None, b"x") for i in range(APIServerAdapter._MAX_UPLOAD_PARTS + 5)]
    )
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post("/api/sessions/s1/attachments", data=body, headers=headers)
        assert resp.status == 400
        assert (await resp.json())["error"]["code"] == "too_many_attachments"
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_a_non_multipart_upload_is_refused(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post("/api/sessions/s1/attachments", json={"file": "nope"})
        assert resp.status == 415
        assert (await resp.json())["error"]["code"] == "invalid_content_type"


# ===========================================================================
# API: delete + session cascade
# ===========================================================================


@pytest.mark.asyncio
async def test_delete_removes_bytes_and_metadata(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "a.txt", "text/plain", TXT)])
        (meta,) = (await resp.json())["data"]

        rm = await cli.delete(f"/api/sessions/s1/attachments/{meta['id']}")
        assert rm.status == 200
        assert (await rm.json())["deleted"] is True

        assert (await cli.get(f"/api/sessions/s1/attachments/{meta['id']}/content")).status == 404
        assert (await (await cli.get("/api/sessions/s1/attachments")).json())["data"] == []
        # Deleting twice is a 404, not a 500.
        assert (await cli.delete(f"/api/sessions/s1/attachments/{meta['id']}")).status == 404
    assert _disk_files(store) == []


@pytest.mark.asyncio
async def test_deleting_the_session_cascades_attachment_cleanup_with_a_receipt(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        await _mk_session(cli, "s2")
        await _upload(
            cli,
            "s1",
            [("files", "a.txt", "text/plain", TXT), ("files", "b.png", "image/png", PNG)],
        )
        await _upload(cli, "s2", [("files", "c.txt", "text/plain", TXT)])
        assert len(_disk_files(store)) == 3

        gone = await cli.delete("/api/sessions/s1")
        assert gone.status == 200
        payload = await gone.json()
        assert payload["attachments"] == {
            "requested": 2,
            "deleted": 2,
            "bytes_removal_failed": [],
        }

    # Only the untouched session's attachment survives.
    assert len(_disk_files(store)) == 1
    assert store.list_for_session("s1") == []
    assert len(store.list_for_session("s2")) == 1


# ===========================================================================
# API: download headers
# ===========================================================================


@pytest.mark.asyncio
async def test_download_uses_safe_attachment_headers(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "report.pdf", "application/pdf", PDF)])
        (meta,) = (await resp.json())["data"]

        got = await cli.get(f"/api/sessions/s1/attachments/{meta['id']}/content")
        assert got.status == 200
        assert got.headers["Content-Type"] == "application/pdf"
        assert got.headers["X-Content-Type-Options"] == "nosniff"
        assert got.headers["Accept-Ranges"] == "none"
        assert got.headers["Content-Disposition"].startswith('attachment; filename="report.pdf"')
        assert got.headers["Content-Length"] == str(len(PDF))
        assert await got.read() == PDF


@pytest.mark.asyncio
async def test_download_ignores_byte_range_requests(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "a.pdf", "application/pdf", PDF)])
        (meta,) = (await resp.json())["data"]
        got = await cli.get(
            f"/api/sessions/s1/attachments/{meta['id']}/content",
            headers={"Range": "bytes=0-3"},
        )
        assert got.status == 200
        assert await got.read() == PDF


@pytest.mark.asyncio
async def test_download_content_type_comes_from_verified_bytes_not_the_claim(adapter):
    """An image uploaded with no declared type is still served as its real type."""
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await _upload(cli, "s1", [("files", "mystery", None, PNG)])
        (meta,) = (await resp.json())["data"]
        assert meta["mime_type"] == "image/png"
        got = await cli.get(f"/api/sessions/s1/attachments/{meta['id']}/content")
        assert got.headers["Content-Type"] == "image/png"


# ===========================================================================
# Chat referencing
# ===========================================================================


def _agent_user_message(adapter) -> object:
    assert adapter._run_agent.await_count == 1
    return adapter._run_agent.await_args.kwargs["user_message"]


@pytest.mark.asyncio
async def test_text_only_chat_is_unchanged_when_no_attachments_are_referenced(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post("/api/sessions/s1/chat", json={"message": "hello there"})
        assert resp.status == 200
    assert _agent_user_message(adapter) == "hello there"


@pytest.mark.asyncio
async def test_an_empty_attachment_id_list_is_identical_to_omitting_it(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post(
            "/api/sessions/s1/chat", json={"message": "hello there", "attachment_ids": []}
        )
        assert resp.status == 200
    assert _agent_user_message(adapter) == "hello there"


@pytest.mark.asyncio
async def test_a_text_attachment_is_injected_bounded_and_labeled(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "notes.md", "text/markdown", MD)])
        (meta,) = (await up.json())["data"]
        resp = await cli.post(
            "/api/sessions/s1/chat",
            json={"message": "summarize", "attachment_ids": [meta["id"]]},
        )
        assert resp.status == 200

    content = _agent_user_message(adapter)
    # All-text turn collapses to a plain string, same as the normalizer does.
    assert isinstance(content, str)
    assert "summarize" in content
    assert meta["id"] in content
    assert "notes.md" in content
    assert "markdown body" in content


@pytest.mark.asyncio
async def test_an_image_attachment_becomes_a_native_multimodal_part(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "p.png", "image/png", PNG)])
        (meta,) = (await up.json())["data"]
        resp = await cli.post(
            "/api/sessions/s1/chat",
            json={"message": "what is this", "attachment_ids": [meta["id"]]},
        )
        assert resp.status == 200

    content = _agent_user_message(adapter)
    assert isinstance(content, list)
    images = [p for p in content if p.get("type") == "image_url"]
    assert len(images) == 1
    assert images[0]["image_url"]["url"].startswith("data:image/png;base64,")
    texts = " ".join(p["text"] for p in content if p.get("type") == "text")
    assert "what is this" in texts and meta["id"] in texts


@pytest.mark.asyncio
async def test_a_pdf_is_metadata_only_and_never_leaks_a_path(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "brief.pdf", "application/pdf", PDF)])
        (meta,) = (await up.json())["data"]
        resp = await cli.post(
            "/api/sessions/s1/chat",
            json={"message": "read this", "attachment_ids": [meta["id"]]},
        )
        assert resp.status == 200

    content = _agent_user_message(adapter)
    text = content if isinstance(content, str) else json.dumps(content)
    assert "brief.pdf" in text
    assert "not available on this endpoint" in text
    assert str(store.root) not in text
    assert str(store.home) not in text
    assert "MEDIA:" not in text


@pytest.mark.asyncio
async def test_an_attachments_only_turn_needs_no_message_text(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "p.png", "image/png", PNG)])
        (meta,) = (await up.json())["data"]
        resp = await cli.post(
            "/api/sessions/s1/chat", json={"attachment_ids": [meta["id"]]}
        )
        assert resp.status == 200
    assert adapter._run_agent.await_count == 1


@pytest.mark.asyncio
async def test_a_message_with_no_text_and_no_attachments_is_still_rejected(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post("/api/sessions/s1/chat", json={})
        assert resp.status == 400
        assert (await resp.json())["error"]["code"] == "missing_message"
    assert adapter._run_agent.await_count == 0


@pytest.mark.asyncio
async def test_a_mixed_valid_and_invalid_list_fails_before_agent_execution(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "a.txt", "text/plain", TXT)])
        (meta,) = (await up.json())["data"]
        resp = await cli.post(
            "/api/sessions/s1/chat",
            json={
                "message": "go",
                "attachment_ids": [meta["id"], sa.new_attachment_id()],
            },
        )
        assert resp.status == 404
        assert (await resp.json())["error"]["code"] == "attachment_not_found"
    assert adapter._run_agent.await_count == 0


@pytest.mark.asyncio
async def test_too_many_referenced_attachments_fail_before_agent_execution(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        ids = []
        for i in range(5):
            up = await _upload(cli, "s1", [("files", f"f{i}.txt", "text/plain", TXT)])
            ids.append((await up.json())["data"][0]["id"])
        resp = await cli.post(
            "/api/sessions/s1/chat",
            json={"message": "go", "attachment_ids": ids + [sa.new_attachment_id()]},
        )
        assert resp.status == 400
        assert (await resp.json())["error"]["code"] == "too_many_attachments"
    assert adapter._run_agent.await_count == 0


@pytest.mark.asyncio
async def test_duplicate_ids_in_one_turn_are_rejected(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "a.txt", "text/plain", TXT)])
        (meta,) = (await up.json())["data"]
        resp = await cli.post(
            "/api/sessions/s1/chat",
            json={"message": "go", "attachment_ids": [meta["id"], meta["id"]]},
        )
        assert resp.status == 422
        assert (await resp.json())["error"]["code"] == "attachment_invalid"
    assert adapter._run_agent.await_count == 0


@pytest.mark.asyncio
async def test_a_non_ready_attachment_is_refused_with_409(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "a.txt", "text/plain", TXT)])
        (meta,) = (await up.json())["data"]
        store._conn.execute(
            "UPDATE attachments SET status = 'quarantined' WHERE id = ?", (meta["id"],)
        )
        store._conn.commit()

        resp = await cli.post(
            "/api/sessions/s1/chat",
            json={"message": "go", "attachment_ids": [meta["id"]]},
        )
        assert resp.status == 409
        assert (await resp.json())["error"]["code"] == "attachment_not_ready"

        dl = await cli.get(f"/api/sessions/s1/attachments/{meta['id']}/content")
        assert dl.status == 409
    assert adapter._run_agent.await_count == 0


@pytest.mark.asyncio
async def test_attachment_ids_must_be_an_array(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post(
            "/api/sessions/s1/chat", json={"message": "go", "attachment_ids": "att_x"}
        )
        assert resp.status == 400
        assert (await resp.json())["error"]["code"] == "invalid_attachment_ids"
    assert adapter._run_agent.await_count == 0


@pytest.mark.asyncio
async def test_one_attachment_can_be_referenced_by_multiple_turns(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "a.txt", "text/plain", TXT)])
        (meta,) = (await up.json())["data"]
        for _ in range(2):
            resp = await cli.post(
                "/api/sessions/s1/chat",
                json={"message": "again", "attachment_ids": [meta["id"]]},
            )
            assert resp.status == 200
    assert adapter._run_agent.await_count == 2


@pytest.mark.asyncio
async def test_a_deleted_attachment_can_no_longer_be_referenced(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "a.txt", "text/plain", TXT)])
        (meta,) = (await up.json())["data"]
        await cli.delete(f"/api/sessions/s1/attachments/{meta['id']}")
        resp = await cli.post(
            "/api/sessions/s1/chat",
            json={"message": "go", "attachment_ids": [meta["id"]]},
        )
        assert resp.status == 404
    assert adapter._run_agent.await_count == 0


@pytest.mark.asyncio
async def test_the_streaming_endpoint_validates_attachments_before_running(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.post(
            "/api/sessions/s1/chat/stream",
            json={"message": "go", "attachment_ids": [sa.new_attachment_id()]},
        )
        assert resp.status == 404
        assert (await resp.json())["error"]["code"] == "attachment_not_found"
    assert adapter._run_agent.await_count == 0


@pytest.mark.asyncio
async def test_injected_text_is_capped_at_the_advertised_per_file_limit(adapter):
    limit = APIServerAdapter._effective_text_injection_bytes()
    payload = b"A" * (limit + 5000)
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        up = await _upload(cli, "s1", [("files", "big.txt", "text/plain", payload)])
        (meta,) = (await up.json())["data"]
        resp = await cli.post(
            "/api/sessions/s1/chat",
            json={"message": "go", "attachment_ids": [meta["id"]]},
        )
        assert resp.status == 200

    content = _agent_user_message(adapter)
    text = content if isinstance(content, str) else json.dumps(content)
    assert text.count("A") <= limit
    assert "(truncated)" in text


# ===========================================================================
# Capabilities
# ===========================================================================


@pytest.mark.asyncio
async def test_capabilities_advertise_the_attachment_contract(adapter):
    async with TestClient(TestServer(_app(adapter))) as cli:
        resp = await cli.get("/v1/capabilities")
        data = await resp.json()

    assert data["features"]["session_attachments"] is True
    caps = data["attachments"]
    assert caps["session_scoped"] is True
    assert caps["upload"] == "/api/sessions/{session_id}/attachments"
    assert caps["max_files_per_turn"] == 5
    assert caps["max_bytes_per_file"] == 10485760
    assert caps["accepted_mime_types"] == [
        "image/jpeg",
        "image/png",
        "image/webp",
        "application/pdf",
        "text/plain",
        "text/markdown",
    ]
    # The advertised text cap is the one actually applied, not the ADR ceiling.
    assert caps["max_text_injection_bytes"] == APIServerAdapter._effective_text_injection_bytes()
    assert data["endpoints"]["session_attachment_upload"] == {
        "method": "POST",
        "path": "/api/sessions/{session_id}/attachments",
    }


@pytest.mark.asyncio
async def test_capabilities_omit_attachments_when_the_store_is_unavailable(adapter):
    adapter._ensure_attachment_store_async = AsyncMock(return_value=None)
    async with TestClient(TestServer(_app(adapter))) as cli:
        resp = await cli.get("/v1/capabilities")
        data = await resp.json()

    assert data["features"]["session_attachments"] is False
    assert "attachments" not in data
    assert "session_attachment_upload" not in data["endpoints"]


@pytest.mark.asyncio
async def test_attachment_routes_report_503_when_the_store_is_unavailable(adapter):
    adapter._ensure_attachment_store_async = AsyncMock(return_value=None)
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        resp = await cli.get("/api/sessions/s1/attachments")
        assert resp.status == 503
        assert (await resp.json())["error"]["code"] == "attachments_unavailable"


@pytest.mark.asyncio
async def test_the_upload_route_gets_a_wider_body_envelope_than_other_routes(adapter):
    """The global cap still applies everywhere else."""
    from gateway.platforms.api_server import MAX_REQUEST_BYTES, _max_request_bytes_for

    class _Req:
        def __init__(self, method, path):
            self.method = method
            self.path = path

    assert (
        _max_request_bytes_for(_Req("POST", "/api/sessions/s1/attachments"))
        == sa.MAX_UPLOAD_REQUEST_BYTES
    )
    assert (
        _max_request_bytes_for(_Req("POST", "/p/scout/api/sessions/s1/attachments"))
        == sa.MAX_UPLOAD_REQUEST_BYTES
    )
    assert _max_request_bytes_for(_Req("POST", "/api/sessions/s1/chat")) == MAX_REQUEST_BYTES
    assert _max_request_bytes_for(_Req("POST", "/v1/chat/completions")) == MAX_REQUEST_BYTES
    # Not a POST → no exemption.
    assert (
        _max_request_bytes_for(_Req("PATCH", "/api/sessions/s1/attachments"))
        == MAX_REQUEST_BYTES
    )


@pytest.mark.asyncio
async def test_multiplex_profile_prefix_routes_are_registered_for_attachments(adapter):
    paths = {(m, p) for m, p, _ in adapter._http_route_table()}
    assert ("POST", "/api/sessions/{session_id}/attachments") in paths
    assert ("GET", "/api/sessions/{session_id}/attachments") in paths
    assert (
        "GET",
        "/api/sessions/{session_id}/attachments/{attachment_id}/content",
    ) in paths
    assert ("DELETE", "/api/sessions/{session_id}/attachments/{attachment_id}") in paths


# ===========================================================================
# Concurrency
# ===========================================================================


@pytest.mark.asyncio
async def test_concurrent_uploads_to_one_session_all_land_distinctly(adapter, store):
    async with TestClient(TestServer(_app(adapter))) as cli:
        await _mk_session(cli, "s1")
        results = await asyncio.gather(
            *[
                _upload(cli, "s1", [("files", f"c{i}.txt", "text/plain", TXT)])
                for i in range(8)
            ]
        )
        assert [r.status for r in results] == [201] * 8
        ids = {(await r.json())["data"][0]["id"] for r in results}
        assert len(ids) == 8

        listed = await cli.get("/api/sessions/s1/attachments")
        assert {m["id"] for m in (await listed.json())["data"]} == ids
    assert len(_disk_files(store)) == 8
