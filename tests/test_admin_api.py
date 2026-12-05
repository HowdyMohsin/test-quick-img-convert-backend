"""Admin API tests: dashboard, users, team, settings, reports, audit log."""

from conftest import (
    STAFF_EMAIL,
    STAFF_PASSWORD,
    USER_EMAIL,
    csrf_headers,
    login_as,
    login_super,
)


def _read_setting(client, key):
    """Read one stored site_settings row straight from the test DB."""
    from test_auth import db_write

    out = []

    def _fn(s):
        from app.models import SiteSetting

        row = s.get(SiteSetting, key)
        out.append(None if row is None else row.value)

    db_write(client.db_path, _fn)
    return out[0]


def test_unauthenticated_admin_api_returns_standard_error(client):
    resp = client.get("/admin/dashboard")
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "admin_auth_required"


def test_dashboard_returns_kpi_shape(client):
    login_super(client)
    resp = client.get("/admin/dashboard")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    kpis = body["kpis"]
    assert kpis["users"] == 1
    assert kpis["conversions_today"] == 6  # 5 done + 1 failed today
    assert kpis["success_rate"] == 83.3
    assert kpis["active_subscriptions"] == 1
    assert kpis["mrr_cents"] == 400  # basic monthly
    assert kpis["pending_approvals"] == 1
    assert len(body["chart_30d"]) == 30
    assert body["top_pairs"][0]["pair_slug"] == "jpg-to-png"
    assert len(body["recent_errors"]) == 1
    assert body["recent_errors"][0]["error_code"] == "engine_missing"
    assert body["disabled_pair_alerts"][0]["pair_slug"] == "heic-to-jpg"


def test_dashboard_and_report_counts_exclude_unverified_users(client):
    """No-unverified rule: dashboard/reports count verified users only.

    Seeds one extra unverified user (created today, never verified) next
    to the fixture's one verified user; every user count must still be 1.
    """
    from test_auth import db_write

    def _seed_pending(s):
        from app.models import User

        s.add(User(
            email="pending@example.com",
            display_name="Pending User",
            plan="free",
            banned=False,
            email_verified_at=None,
        ))

    db_write(client.db_path, _seed_pending)
    login_super(client)

    resp = client.get("/admin/dashboard")
    assert resp.status_code == 200, resp.text
    kpis = resp.json()["kpis"]
    assert kpis["users"] == 1
    assert kpis["new_users_today"] == 1

    resp = client.get("/admin/reports")
    assert resp.status_code == 200, resp.text
    assert resp.json()["funnel"]["free"] == 1

    resp = client.get("/admin/reports/funnel")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_users"] == 1
    assert body["free_signups_in_range"] == 1

    # The danger export lists real (verified) users only.
    resp = client.get("/admin/settings/danger/export")
    assert resp.status_code == 200, resp.text
    emails = [u["email"] for u in resp.json()["users"]]
    assert emails == [USER_EMAIL]


def test_staff_without_section_permission_gets_403(client):
    login_as(client, STAFF_EMAIL, STAFF_PASSWORD)
    assert client.get("/admin/dashboard").status_code == 200
    resp = client.get("/admin/users")
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "admin_forbidden"
    resp = client.get("/admin/reports/conversions")
    assert resp.status_code == 403


def test_users_list_search_and_pagination(client):
    login_super(client)
    resp = client.get("/admin/users?q=user@example")
    assert resp.status_code == 200
    assert resp.json()["total"] == 1
    assert resp.json()["items"][0]["email"] == USER_EMAIL
    resp = client.get("/admin/users?q=nobody")
    assert resp.json()["total"] == 0
    resp = client.get("/admin/users?plan=pro")
    assert resp.json()["total"] == 0
    resp = client.get("/admin/users?plan=free")
    assert resp.json()["total"] == 1


def test_user_detail_shape(client):
    login_super(client)
    resp = client.get(f"/admin/users/{client.user_id}")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["usage"] == {"today": {"used": 6, "limit": 25}, "month": {"used": 7}}
    assert body["subscription"]["plan_id"] == "basic"
    assert len(body["payment_requests"]) == 2
    assert len(body["payments"]) == 1
    assert body["payments"][0]["receipt_no"] == "QIC-2026-000001"
    assert len(body["jobs"]) == 7
    assert body["notes"] == ""


def test_ban_with_reason_revokes_user_sessions(client):
    login_super(client)
    resp = client.post(
        f"/admin/users/{client.user_id}/ban",
        json={"reason": "payment fraud"},
        headers=csrf_headers(client),
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["sessions_revoked"] == 1
    assert resp.json()["user"]["banned"] is True
    # The user's sessions are revoked; detail shows the revoked session.
    detail = client.get(f"/admin/users/{client.user_id}").json()
    assert detail["sessions"][0]["revoked"] is True
    # Unban requires a reason too.
    resp = client.post(
        f"/admin/users/{client.user_id}/unban",
        json={"reason": "appeal accepted"},
        headers=csrf_headers(client),
    )
    assert resp.status_code == 200
    assert resp.json()["user"]["banned"] is False


def test_ban_without_reason_is_rejected(client):
    login_super(client)
    resp = client.post(
        f"/admin/users/{client.user_id}/ban",
        json={"reason": "   "},
        headers=csrf_headers(client),
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "reason_required"


def test_audit_log_row_written_with_before_after_on_mutation(client):
    login_super(client)
    client.post(
        f"/admin/users/{client.user_id}/ban",
        json={"reason": "audit check"},
        headers=csrf_headers(client),
    )
    resp = client.get("/admin/audit?action=users.ban")
    assert resp.status_code == 200, resp.text
    items = resp.json()["items"]
    assert len(items) == 1
    row = items[0]
    assert row["admin_email"] == "admin@qic.local"
    assert row["target"] == client.user_id
    assert row["before"]["banned"] is False
    assert row["after"]["banned"] is True
    assert row["after"]["ban_reason"] == "audit check"
    assert row["diff"]["banned"]["before"] is False
    assert row["diff"]["banned"]["after"] is True
    # CSV export works and contains the action.
    csv_resp = client.get("/admin/audit/export")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "users.ban" in csv_resp.text


def test_change_plan_extend_cancel_and_notes(client):
    login_super(client)
    headers = csrf_headers(client)
    resp = client.post(
        f"/admin/users/{client.user_id}/change-plan",
        json={"plan": "pro", "reason": "goodwill upgrade", "complimentary_days": 30},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["user"]["plan"] == "pro"
    resp = client.post(
        f"/admin/users/{client.user_id}/extend-period",
        json={"days": 15, "reason": "compensation"},
        headers=headers,
    )
    assert resp.status_code == 200
    resp = client.post(
        f"/admin/users/{client.user_id}/cancel-subscription",
        json={"reason": "user asked to cancel"},
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["subscription"]["cancel_at_period_end"] is True
    resp = client.post(
        f"/admin/users/{client.user_id}/force-signout",
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["signed_out_sessions"] == 1
    resp = client.patch(
        f"/admin/users/{client.user_id}/notes",
        json={"notes": "VIP customer, handle with care."},
        headers=headers,
    )
    assert resp.status_code == 200
    detail = client.get(f"/admin/users/{client.user_id}").json()
    assert detail["notes"] == "VIP customer, handle with care."


def test_team_crud_and_reset_link(client):
    login_super(client)
    headers = csrf_headers(client)
    resp = client.post(
        "/admin/team",
        json={
            "email": "newstaff@qic.local",
            "password": "NewStaffPass123",
            "role": "staff",
            "permissions": {"users": ["read"]},
        },
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    member = resp.json()
    assert member["must_change_password"] is True  # forced change at first login
    assert member["role"] == "staff"
    resp = client.post(
        f"/admin/team/{member['id']}/reset-link", headers=headers
    )
    assert resp.status_code == 200
    assert "/admin/reset-password?token=" in resp.json()["reset_link"]
    resp = client.patch(
        f"/admin/team/{member['id']}",
        json={"permissions": {"users": ["read", "write"], "dashboard": ["read"]}},
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["permissions"]["users"] == ["read", "write"]
    resp = client.delete(f"/admin/team/{member['id']}", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["deleted"] is True
    # Cannot delete your own account.
    me = client.get("/admin/auth/me").json()
    resp = client.delete(f"/admin/team/{me['id']}", headers=headers)
    assert resp.status_code == 422
    # Bad permission section is rejected.
    resp = client.post(
        "/admin/team",
        json={"email": "bad@qic.local", "password": "BadStaffPass123",
              "role": "staff", "permissions": {"nope": ["read"]}},
        headers=headers,
    )
    assert resp.status_code == 422


def test_team_create_accepts_display_name_and_dict_permissions(client):
    # Regression test for the Team > Add admin panel bug: the admin form
    # used to send no password and permissions as a list of section names,
    # so creation failed with "Invalid value for password." (and would
    # then have failed with "Invalid value for permissions."). The form
    # now sends a password and a dict keyed by section; the name must be
    # stored and returned instead of silently dropped.
    login_super(client)
    headers = csrf_headers(client)
    resp = client.post(
        "/admin/team",
        json={
            "email": "named@qic.local",
            "display_name": "Named Admin",
            "password": "NamedAdminPass123",
            "role": "staff",
            "permissions": {"users": ["read", "write"], "dashboard": ["read"]},
        },
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    member = resp.json()
    assert member["display_name"] == "Named Admin"
    assert member["permissions"]["users"] == ["read", "write"]
    # No password at all -> the required field fails validation.
    resp = client.post(
        "/admin/team",
        json={"email": "nopw@qic.local", "role": "staff", "permissions": {}},
        headers=headers,
    )
    assert resp.status_code == 422
    # Permissions as a list (the old admin form shape) -> rejected.
    resp = client.post(
        "/admin/team",
        json={"email": "list@qic.local", "password": "ListPermsPass123",
              "role": "staff", "permissions": ["users", "dashboard"]},
        headers=headers,
    )
    assert resp.status_code == 422
    # Short password -> the backend's friendly 422, not a raw code.
    resp = client.post(
        "/admin/team",
        json={"email": "short@qic.local", "password": "short",
              "role": "staff", "permissions": {}},
        headers=headers,
    )
    assert resp.status_code == 422
    assert "at least 8" in resp.json()["error"]["message"]


def test_settings_general_and_limits(client):
    login_super(client)
    headers = csrf_headers(client)
    resp = client.patch(
        "/admin/settings/general",
        json={"pkr_per_usd": 280.0, "support_email": "support@qic.local",
              "approval_window_text": "Approved within 24 hours"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["pkr_per_usd"] == 280.0
    resp = client.get("/admin/settings/general")
    assert resp.json()["support_email"] == "support@qic.local"
    assert resp.json()["quota_tz"] == "Asia/Karachi"
    resp = client.patch(
        "/admin/settings/general",
        json={"pkr_per_usd": -5},
        headers=headers,
    )
    assert resp.status_code == 422
    resp = client.patch(
        "/admin/settings/limits",
        json={"retention_hours": 48, "upload_rate_per_min": 60},
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["retention_hours"] == 48


def test_settings_aggregate_endpoint(client):
    # The admin General/Limits pages call the single /admin/settings
    # endpoint (previously missing -> 404); it merges general + limits
    # and accepts the pages' field names (quota_timezone, max_batch,
    # max_file_mb) as aliases of the canonical keys.
    login_super(client)
    headers = csrf_headers(client)
    resp = client.get("/admin/settings")
    assert resp.status_code == 200, resp.text
    assert resp.json()["quota_tz"] == "Asia/Karachi"
    assert resp.json()["quota_timezone"] == "Asia/Karachi"
    assert resp.json()["retention_hours"] == 24
    assert resp.json()["approval_window_hours"] == 24
    resp = client.patch(
        "/admin/settings",
        json={"quota_timezone": "Europe/London", "max_batch": 50,
              "max_file_mb": 1024, "approval_window_hours": 12},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["quota_tz"] == "Europe/London"
    assert body["quota_timezone"] == "Europe/London"
    assert body["max_batch_files"] == 50
    assert body["max_batch"] == 50
    assert body["max_upload_mb"] == 1024
    assert body["max_file_mb"] == 1024
    assert body["approval_window_hours"] == 12
    # The section endpoints read the same canonical keys.
    resp = client.get("/admin/settings/general")
    assert resp.json()["quota_tz"] == "Europe/London"
    resp = client.get("/admin/settings/limits")
    assert resp.json()["max_batch_files"] == 50
    assert resp.json()["max_upload_mb"] == 1024
    # Validation mirrors the section endpoints.
    resp = client.patch("/admin/settings", json={"pkr_per_usd": -1}, headers=headers)
    assert resp.status_code == 422
    resp = client.patch("/admin/settings", json={"quota_timezone": "Not/AZone"}, headers=headers)
    assert resp.status_code == 422


def test_settings_email_placeholders_and_smtp_check_shape(client, monkeypatch):
    login_super(client)
    headers = csrf_headers(client)
    resp = client.get("/admin/settings/email")
    assert resp.status_code == 200
    assert "{name}" in resp.json()["placeholders"]
    assert "{reference}" in resp.json()["placeholders"]
    assert resp.json()["email_provider"] == "smtp"  # default provider
    resp = client.patch(
        "/admin/settings/email",
        json={"templates": [
            {"key": "welcome", "subject": "Welcome {name}",
             "body": "Hi {name}, your plan is {plan}."}
        ]},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    resp = client.patch(
        "/admin/settings/email",
        json={"templates": [
            {"key": "welcome", "subject": "Hi", "body": "Hello {unknown}!"}
        ]},
        headers=headers,
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "invalid_placeholder"
    # Email is not configured in this environment: the check fails cleanly
    # in the standard error shape instead of hanging or crashing.
    resp = client.post("/admin/settings/email/test", headers=headers)
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "email_not_configured"
    # Saving SMTP + Resend settings in the panel stores them, and GET
    # then shows the REAL stored values (owner order: the admin sees
    # his own password, not stars), with the *_set booleans true so the
    # "Saved" badge survives a reload. The OTP lengths show their
    # effective values (defaults 6 / 8 until changed).
    resp = client.patch(
        "/admin/settings/email",
        json={"smtp_host": "smtp.gmail.com", "smtp_port": 587,
              "smtp_user": "owner@example.com", "smtp_password": "app-pass",
              "smtp_from": "owner@example.com",
              "resend_api_key": "re_test_123",
              "resend_from": "noreply@example.com"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["smtp"]["smtp_host"] == "smtp.gmail.com"
    assert body["smtp"]["smtp_port"] == 587
    assert body["smtp"]["smtp_user"] == "owner@example.com"
    assert body["smtp"]["smtp_password"] == "app-pass"
    assert body["smtp"]["smtp_from"] == "owner@example.com"
    assert body["resend"]["resend_api_key"] == "re_test_123"
    assert body["resend"]["resend_from"] == "noreply@example.com"
    assert body["smtp_password_set"] is True
    assert body["resend_api_key_set"] is True
    # OTP lengths are FIXED (owner order 2026-12-05): no length keys
    # in the GET response any more.
    assert "otp_verification_length" not in body
    assert "otp_reset_length" not in body
    assert _read_setting(client, "smtp_host") == "smtp.gmail.com"
    assert _read_setting(client, "resend_api_key") == "re_test_123"
    # A partial save never wipes the other transport: a Resend-only
    # save keeps every SMTP field, and an SMTP-only save keeps the key.
    resp = client.patch(
        "/admin/settings/email",
        json={"resend_api_key": "re_test_456", "smtp_host": ""},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["smtp"]["smtp_host"] == "smtp.gmail.com"
    assert body["resend"]["resend_api_key"] == "re_test_456"
    assert body["resend_api_key_set"] is True
    assert _read_setting(client, "resend_api_key") == "re_test_456"
    resp = client.patch(
        "/admin/settings/email",
        json={"smtp_host": "smtp.example.com", "resend_api_key": ""},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["smtp"]["smtp_host"] == "smtp.example.com"
    assert resp.json()["resend"]["resend_api_key"] == "re_test_456"
    assert _read_setting(client, "resend_api_key") == "re_test_456"
    # Empty values and the masked value never overwrite what is stored.
    resp = client.patch(
        "/admin/settings/email",
        json={"smtp_host": "", "smtp_password": "********",
              "resend_api_key": "********"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    assert _read_setting(client, "smtp_host") == "smtp.example.com"
    assert _read_setting(client, "smtp_password") == "app-pass"
    assert _read_setting(client, "resend_api_key") == "re_test_456"
    assert resp.json()["smtp"]["smtp_password"] == "app-pass"
    assert resp.json()["resend"]["resend_api_key"] == "re_test_456"
    assert resp.json()["smtp_password_set"] is True
    assert resp.json()["resend_api_key_set"] is True
    # OTP lengths are FIXED (owner order 2026-12-05): the old length
    # fields are ignored — sending them saves nothing and the GET
    # response never carries length keys.
    resp = client.patch("/admin/settings/email",
                        json={"otp_verification_length": 3,
                              "otp_reset_length": 13}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert "otp_verification_length" not in resp.json()
    assert "otp_reset_length" not in resp.json()
    assert _read_setting(client, "otp_verification_length") is None
    assert _read_setting(client, "otp_reset_length") is None
    # Active provider: default smtp; only "smtp" | "resend" accepted
    # (anything else is a clear 400); the value is stored lowercase.
    assert resp.json()["email_provider"] == "smtp"
    resp = client.patch("/admin/settings/email",
                        json={"email_provider": "ses"}, headers=headers)
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"]["code"] == "invalid_email_provider"
    resp = client.patch("/admin/settings/email",
                        json={"email_provider": "RESEND"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["email_provider"] == "resend"
    assert _read_setting(client, "email_provider") == "resend"
    # The check tests the ACTIVE provider and reports it: with the
    # provider set to resend it goes via Resend; switching to smtp
    # makes the same stored Resend key ignored and the check go via SMTP.
    monkeypatch.setattr("app.mail.send_mail_sync", lambda *a, **k: None)
    resp = client.post("/admin/settings/email/test",
                       json={"to_email": "check@example.com"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"sent": True, "to": "check@example.com", "via": "resend"}
    resp = client.patch("/admin/settings/email",
                        json={"email_provider": "smtp"}, headers=headers)
    assert resp.status_code == 200, resp.text
    resp = client.post("/admin/settings/email/test",
                       json={"to_email": "check@example.com"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"sent": True, "to": "check@example.com", "via": "smtp"}


def test_settings_email_placeholders_include_receipt_and_old_email(client):
    """{receipt_no} (payment_approved) and {old_email}
    (email_change_notice) are real placeholders the senders pass, so
    a template using them must save instead of 422."""
    login_super(client)
    headers = csrf_headers(client)
    resp = client.patch(
        "/admin/settings/email",
        json={"templates": [
            {"key": "payment_approved", "subject": "Approved {receipt_no}",
             "body": "Receipt {receipt_no} for the {plan} plan."},
            {"key": "email_change_notice", "subject": "Changed",
             "body": "From {old_email} to {new_email}."},
        ]},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    resp = client.get("/admin/settings/email")
    assert "{receipt_no}" in resp.json()["placeholders"]
    assert "{old_email}" in resp.json()["placeholders"]


def test_email_legacy_rows_hidden_but_used_for_sending(client, monkeypatch):
    """Legacy smtp_* rows (saved before this build) are never shown in
    the form — GET stays empty and the *_set flags stay false — but the
    mail transport still uses them until the owner re-saves them."""
    from test_auth import db_write

    def _seed(s):
        from app.models import SiteSetting

        for key, value in (
            ("smtp_host", "legacy.example.com"),
            ("smtp_port", 587),
            ("smtp_user", "legacy@example.com"),
            ("smtp_password", "legacy-pass"),
            ("smtp_from", "legacy@example.com"),
        ):
            s.add(SiteSetting(key=key, value=value))

    db_write(client.db_path, _seed)
    login_super(client)
    headers = csrf_headers(client)
    body = client.get("/admin/settings/email").json()
    assert body["smtp"] == {k: "" for k in (
        "smtp_host", "smtp_port", "smtp_user", "smtp_password",
        "smtp_from", "smtp_use_tls")}
    assert body["resend"] == {"resend_api_key": "", "resend_from": ""}
    assert body["smtp_password_set"] is False
    assert body["resend_api_key_set"] is False
    # OTP lengths are FIXED (owner order 2026-12-05): no length keys
    # in the GET response any more.
    assert "otp_verification_length" not in body
    assert "otp_reset_length" not in body
    calls = []

    def _fake_send(*args, **kwargs):
        calls.append((args, kwargs))

    monkeypatch.setattr("app.mail.send_mail_sync", _fake_send)
    resp = client.post("/admin/settings/email/test",
                       json={"to_email": "check@example.com"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"sent": True, "to": "check@example.com", "via": "smtp"}
    assert calls[0][1]["email_settings"]["smtp_host"] == "legacy.example.com"


def test_settings_legal_markdown(client):
    login_super(client)
    headers = csrf_headers(client)
    resp = client.patch(
        "/admin/settings/legal",
        json={"legal_privacy": "# Privacy\nFiles are deleted after 24 hours.",
              "legal_terms": "# Terms\nBe kind."},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    resp = client.get("/admin/settings/legal")
    assert resp.json()["legal_privacy"].startswith("# Privacy")


def test_reports_and_csv_export(client):
    login_super(client)
    resp = client.get("/admin/reports/conversions")
    assert resp.status_code == 200, resp.text
    assert resp.json()["summary"]["conversions"] == 7
    assert resp.json()["summary"]["failed"] == 1
    resp = client.get("/admin/reports/revenue")
    assert resp.status_code == 200
    assert resp.json()["total_revenue_cents"] == 900
    assert resp.json()["by_provider"][0]["provider_key"] == "easypaisa"
    assert resp.json()["mrr_cents"] == 400
    resp = client.get("/admin/reports/funnel")
    assert resp.status_code == 200
    assert resp.json()["anonymous_conversions"] == 2
    assert resp.json()["total_users"] == 1
    resp = client.get("/admin/reports/top-pairs")
    assert resp.json()["top_pairs"][0] == {
        "pair_slug": "jpg-to-png", "conversions": 6}
    resp = client.get("/admin/reports/errors")
    assert resp.json()["by_error_code"][0]["error_code"] == "engine_missing"
    csv_resp = client.get("/admin/reports/export?type=top-pairs")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "jpg-to-png" in csv_resp.text
    resp = client.get("/admin/reports/export?type=nope")
    assert resp.status_code == 422


def test_danger_purge_and_export(client):
    login_super(client)
    headers = csrf_headers(client)
    resp = client.post("/admin/settings/danger/purge", headers=headers)
    assert resp.status_code == 200, resp.text
    # The conftest seed includes exactly ONE job created 25 hours ago
    # — past the 1-day history_retention_days default — so it purges;
    # the 6 recent jobs survive (a second purge finds nothing).
    assert resp.json()["jobs_purged"] == 1, resp.text
    resp = client.post("/admin/settings/danger/purge", headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["jobs_purged"] == 0
    resp = client.get("/admin/settings/danger/export")
    assert resp.status_code == 200
    assert "attachment" in resp.headers["content-type"] or "json" in resp.headers["content-type"]
    assert USER_EMAIL in resp.text
    assert "password_hash" not in resp.text
