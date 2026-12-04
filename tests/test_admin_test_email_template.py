"""The admin email check goes out through the test_email template.

POST /admin/settings/email/test sends via send_template_email with key
"test_email", so the check mail arrives with the designed template the
owner edits in the admin panel (Settings -> Email templates). When no
test_email template is saved (or its body is blank) the plain
hard-coded check message is sent instead, so a check mail never goes
out empty. The template's {name} is the signed-in admin's display
name, or "Test User" when the admin has none.
"""

from conftest import SUPER_EMAIL, csrf_headers, login_super
from test_auth import db_write


def _configure_resend(client, headers):
    resp = client.patch(
        "/admin/settings/email",
        json={"email_provider": "resend", "resend_api_key": "re_test_123",
              "resend_from": "onboarding@resend.dev"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text


def _capture(monkeypatch):
    calls = []

    async def fake_send(to_email, subject, body, html_body=None, attachment=None,
                        *, email_settings=None, template_key=None):
        calls.append({"to": to_email, "subject": subject, "body": body,
                      "html": html_body})
        return True

    monkeypatch.setattr("app.mail.send_mail", fake_send)
    return calls


def _set_admin_display_name(client, name):
    def _fn(s):
        from app.admin_auth import AdminUser

        row = s.query(AdminUser).filter_by(email=SUPER_EMAIL).one()
        row.display_name = name

    db_write(client.db_path, _fn)


def _save_test_email(client, headers, subject, body):
    resp = client.patch(
        "/admin/settings/email",
        json={"templates": [
            {"key": "test_email", "subject": subject, "body": body}
        ]},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text


def test_check_mail_uses_saved_test_email_template(client, monkeypatch):
    login_super(client)
    headers = csrf_headers(client)
    # The template's {name} is the signed-in admin's own name.
    _set_admin_display_name(client, "Boss Admin")
    _save_test_email(
        client, headers, "Test hi {name}",
        "<p>Hi {name}, this is the TEST template.</p>")
    _configure_resend(client, headers)
    calls = _capture(monkeypatch)
    resp = client.post("/admin/settings/email/test",
                       json={"to_email": "check@example.com"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"sent": True, "to": "check@example.com",
                           "via": "resend"}
    assert len(calls) == 1
    assert calls[0]["to"] == "check@example.com"
    assert calls[0]["subject"] == "Test hi Boss Admin"
    assert calls[0]["html"] == "<p>Hi Boss Admin, this is the TEST template.</p>"
    assert "Hi Boss Admin, this is the TEST template." in calls[0]["body"]
    assert "<" not in calls[0]["body"]


def test_check_mail_name_falls_back_to_test_user(client, monkeypatch):
    # The test super admin has no display name, so {name} is "Test User".
    login_super(client)
    headers = csrf_headers(client)
    _save_test_email(client, headers, "Test hi {name}", "Hi {name}.")
    _configure_resend(client, headers)
    calls = _capture(monkeypatch)
    resp = client.post("/admin/settings/email/test",
                       json={"to_email": "check@example.com"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert len(calls) == 1
    assert calls[0]["subject"] == "Test hi Test User"
    assert calls[0]["body"] == "Hi Test User."
    assert calls[0]["html"] is None


def test_check_mail_falls_back_without_test_email_template(client, monkeypatch):
    # No test_email row exists in the test DB: the plain hard-coded
    # check message goes out instead of an empty mail.
    login_super(client)
    headers = csrf_headers(client)
    _configure_resend(client, headers)
    calls = _capture(monkeypatch)
    resp = client.post("/admin/settings/email/test",
                       json={"to_email": "check@example.com"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"sent": True, "to": "check@example.com",
                           "via": "resend"}
    assert len(calls) == 1
    assert calls[0]["subject"] == "Quick IMG Convert — email check"
    assert calls[0]["body"] == (
        "This is a check message from the Quick IMG Convert admin panel.\n\n"
        "If you received this email, email is configured correctly.")
    assert calls[0]["html"] is None


def test_check_mail_falls_back_when_test_email_body_blank(client, monkeypatch):
    login_super(client)
    headers = csrf_headers(client)
    _save_test_email(client, headers, "Ignored subject", "")
    _configure_resend(client, headers)
    calls = _capture(monkeypatch)
    resp = client.post("/admin/settings/email/test",
                       json={"to_email": "check@example.com"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert len(calls) == 1
    assert calls[0]["subject"] == "Quick IMG Convert — email check"
    assert "This is a check message from the Quick IMG Convert admin panel." \
        in calls[0]["body"]
    assert calls[0]["html"] is None
