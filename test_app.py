# test_app.py
import re
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


def _auth_header(email: str, password: str) -> dict:
    """Sign up (idempotent) and log in to get a Bearer token."""
    # signup: allow re-run (201 or 409 if email already exists)
    r = client.post("/auth/signup", json={"email": email, "password": password})
    assert r.status_code in (201, 409)
    # login
    r = client.post("/auth/login", data={"username": email, "password": password})
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_flow():
    email = "t@x.com"
    password = "p"

    # --- auth ---
    auth = _auth_header(email, password)

    # --- create ---
    r = client.post("/notes", json={"title": "t", "content": "c"}, headers=auth)
    assert r.status_code == 201, r.text
    note = r.json()
    note_id = note["id"]
    v0 = note["version"]

    # --- list ---
    r = client.get("/notes", headers=auth)
    assert r.status_code == 200, r.text
    assert any(n["id"] == note_id for n in r.json())

    # --- get one + ETag ---
    r = client.get(f"/notes/{note_id}", headers=auth)
    assert r.status_code == 200, r.text
    etag = r.headers.get("etag") or r.headers.get("ETag")
    assert etag, "ETag header missing"
    m = re.match(r'W/\"(\d+)\"', etag)
    assert m, f"Bad ETag format: {etag}"
    version_header = int(m.group(1))
    assert version_header == v0

    # --- patch with optimistic locking ---
    r = client.patch(
        f"/notes/{note_id}",
        headers={**auth, "If-Match": etag},
        json={"content": "updated"},
    )
    assert r.status_code == 200, r.text
    updated = r.json()
    assert updated["version"] == v0 + 1
    assert updated["content"] == "updated"

    # --- patch with stale If-Match should 409 ---
    stale = 'W/"1"'  # almost certainly stale after prior update
    r = client.patch(
        f"/notes/{note_id}",
        headers={**auth, "If-Match": stale},
        json={"content": "should-fail"},
    )
    assert r.status_code == 409

    # --- delete (idempotent) ---
    r1 = client.delete(f"/notes/{note_id}", headers=auth)
    r2 = client.delete(f"/notes/{note_id}", headers=auth)
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json() == r2.json() == {"ok": True}
