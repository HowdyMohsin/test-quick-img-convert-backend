"""Admin email-template versions: update/delete save the old content,
restore brings it back. Each version records who changed it (the
admin's email + role), and the default test email template can never
be deleted."""

import asyncio

from conftest import SUPER_EMAIL, csrf_headers, login_super


def _save_template(client, headers, key, subject, body):
    resp = client.patch(
        "/admin/settings/email",
        json={"templates": [{"key": key, "subject": subject, "body": body}]},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    return resp


def _live_templates(client):
    resp = client.get("/admin/settings/email")
    assert resp.status_code == 200, resp.text
    return {t["key"]: t for t in resp.json()["templates"]}


def _versions(client, key):
    resp = client.get(f"/admin/settings/email-templates/{key}/versions")
    return resp


def test_update_saves_version_and_not_when_unchanged(client):
    login_super(client)
    headers = csrf_headers(client)
    _save_template(client, headers, "welcome", "Welcome v1", "Hello v1.")
    _save_template(client, headers, "welcome", "Welcome v2", "Hello v2.")
    resp = _versions(client, "welcome")
    assert resp.status_code == 200, resp.text
    versions = resp.json()["versions"]
    assert len(versions) == 1
    assert versions[0]["version"] == 1
    assert versions[0]["action"] == "updated"
    assert versions[0]["subject"] == "Welcome v1"
    assert versions[0]["body"] == "Hello v1."
    assert versions[0]["created_at"]
    # The version records who changed it: the signed-in super admin.
    assert versions[0]["changed_by"] == SUPER_EMAIL
    assert versions[0]["role"] == "super_admin"
    # The live row holds the new content.
    assert _live_templates(client)["welcome"]["subject"] == "Welcome v2"
    # Saving the identical content again versions nothing.
    _save_template(client, headers, "welcome", "Welcome v2", "Hello v2.")
    assert len(_versions(client, "welcome").json()["versions"]) == 1
    # A second real change appends version 2 with the v2 content.
    _save_template(client, headers, "welcome", "Welcome v3", "Hello v3.")
    versions = _versions(client, "welcome").json()["versions"]
    assert len(versions) == 2
    assert [v["version"] for v in versions] == [2, 1]  # newest first
    assert versions[0]["subject"] == "Welcome v2"
    assert versions[1]["subject"] == "Welcome v1"


def test_delete_saves_version_removes_live_row_and_audits(client):
    login_super(client)
    headers = csrf_headers(client)
    _save_template(client, headers, "welcome", "Welcome v1", "Hello v1.")
    resp = client.delete("/admin/settings/email-templates/welcome",
                         headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"deleted": True, "key": "welcome"}
    assert "welcome" not in _live_templates(client)
    versions = _versions(client, "welcome").json()["versions"]
    assert len(versions) == 1
    assert versions[0]["version"] == 1
    assert versions[0]["action"] == "deleted"
    assert versions[0]["subject"] == "Welcome v1"
    assert versions[0]["body"] == "Hello v1."
    assert versions[0]["changed_by"] == SUPER_EMAIL
    assert versions[0]["role"] == "super_admin"
    # The delete is in the audit log.
    resp = client.get("/admin/audit?action=email_template")
    assert resp.status_code == 200, resp.text
    entries = resp.json()["items"]
    assert any(e["action"] == "settings.email_template.delete"
               and e["target"] == "welcome" for e in entries)


def test_restore_brings_back_old_content_and_versions_current(client):
    login_super(client)
    headers = csrf_headers(client)
    _save_template(client, headers, "welcome", "Welcome v1", "Hello v1.")
    _save_template(client, headers, "welcome", "Welcome v2", "Hello v2.")
    version_id = _versions(client, "welcome").json()["versions"][0]["id"]
    resp = client.post(
        f"/admin/settings/email-templates/welcome/versions/{version_id}/restore",
        headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"key": "welcome", "subject": "Welcome v1",
                           "body": "Hello v1."}
    assert _live_templates(client)["welcome"]["subject"] == "Welcome v1"
    # Restoring versioned the v2 live content first (as "updated").
    versions = _versions(client, "welcome").json()["versions"]
    assert [v["version"] for v in versions] == [2, 1]
    assert versions[0]["action"] == "updated"
    assert versions[0]["subject"] == "Welcome v2"
    assert versions[1]["subject"] == "Welcome v1"


def test_restore_recreates_deleted_template(client):
    login_super(client)
    headers = csrf_headers(client)
    _save_template(client, headers, "welcome", "Welcome v1", "Hello v1.")
    client.delete("/admin/settings/email-templates/welcome", headers=headers)
    assert "welcome" not in _live_templates(client)
    version_id = _versions(client, "welcome").json()["versions"][0]["id"]
    resp = client.post(
        f"/admin/settings/email-templates/welcome/versions/{version_id}/restore",
        headers=headers)
    assert resp.status_code == 200, resp.text
    assert _live_templates(client)["welcome"]["subject"] == "Welcome v1"
    # No live row existed, so nothing extra was versioned.
    assert len(_versions(client, "welcome").json()["versions"]) == 1


def test_missing_key_and_version_return_404(client):
    login_super(client)
    headers = csrf_headers(client)
    resp = client.delete("/admin/settings/email-templates/nope",
                         headers=headers)
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "template_not_found"
    resp = _versions(client, "nope")
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "template_versions_not_found"
    _save_template(client, headers, "welcome", "Welcome v1", "Hello v1.")
    resp = client.post(
        "/admin/settings/email-templates/welcome/versions/999999/restore",
        headers=headers)
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "template_version_not_found"
    # A version that belongs to another key is also a 404 for this key.
    _save_template(client, headers, "welcome", "Welcome v2", "Hello v2.")
    version_id = _versions(client, "welcome").json()["versions"][0]["id"]
    resp = client.post(
        "/admin/settings/email-templates/past_due/versions/"
        f"{version_id}/restore",
        headers=headers)
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "template_version_not_found"


def test_delete_test_email_is_refused_but_updating_it_is_allowed(client):
    login_super(client)
    headers = csrf_headers(client)
    # test_email exists (created here via the normal upsert path).
    _save_template(client, headers, "test_email", "Test email v1",
                   "Hello {name}.")
    assert "test_email" in _live_templates(client)
    resp = client.delete("/admin/settings/email-templates/test_email",
                         headers=headers)
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "cannot_delete_default_template"
    # The template is still there, and no "deleted" version was saved.
    assert "test_email" in _live_templates(client)
    assert _versions(client, "test_email").status_code == 404
    # Updating its content through PATCH is still allowed.
    _save_template(client, headers, "test_email", "Test email v2",
                   "Hello again {name}.")
    assert _live_templates(client)["test_email"]["subject"] == "Test email v2"


def test_test_email_is_seeded(client):
    """app.seed.seed() creates the default test_email template (the
    client fixture itself does not run the app seed)."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.models import EmailTemplate
    from app.seed import seed

    async def _run():
        engine = create_async_engine(f"sqlite+aiosqlite:///{client.db_path}")
        factory = async_sessionmaker(bind=engine, expire_on_commit=False)
        async with factory() as db:
            await seed(db)
            row = await db.get(EmailTemplate, "test_email")
            assert row is not None
            assert row.subject == "Test email — Quick IMG Convert"
            assert "{name}" in row.body
            assert "Test email" in row.body
            assert "Start converting" in row.body
            # The logo is inline SVG — email clients block the external
            # logo file, so no external <img> may remain in the body.
            assert "logo-mark.svg" not in row.body
            assert "<svg" in row.body
            assert 'viewBox="0 0 40 40"' in row.body
        await engine.dispose()

    asyncio.run(_run())


def test_seed_heals_test_email_body_to_inline_svg(client):
    """seed() heals an existing test_email row that still carries the
    old external logo <img>: its body becomes the seeded one with the
    inline SVG logo. A body the admin already edited to something else
    is left alone — seed() runs on every deploy, so an admin's explicit
    choice must survive redeploys."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.models import EmailTemplate
    from app.seed import seed

    old_body = ('<p>Hi {name}</p><img src="https://test-quick-img-convert-'
                'frontend.vercel.app/logo-mark.svg" alt="x">')

    async def _run():
        engine = create_async_engine(f"sqlite+aiosqlite:///{client.db_path}")
        factory = async_sessionmaker(bind=engine, expire_on_commit=False)
        async with factory() as db:
            db.add(EmailTemplate(key="test_email",
                                 subject="Test email — Quick IMG Convert",
                                 body=old_body))
            await db.commit()
            await seed(db)
            row = await db.get(EmailTemplate, "test_email")
            assert row is not None
            assert "logo-mark.svg" not in row.body
            assert "<svg" in row.body
            assert "fast, free and secure." in row.body
            # Second run: an admin edit to the body survives the seed.
            row.body = "Custom test body {name}."
            await db.commit()
            await seed(db)
            row = await db.get(EmailTemplate, "test_email")
            assert row.body == "Custom test body {name}."
        await engine.dispose()

    asyncio.run(_run())
