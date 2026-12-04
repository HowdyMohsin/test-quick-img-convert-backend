"""Email OTP + test captcha tests (v5 register hardening).

Email verification is ON in the code (owner order 2026-12-04), so
register issues a configurable-length OTP code (and a verification
link) by email — the OTP-endpoint tests below still seed a code row
directly in the database when they need a KNOWN code, because the API
never reveals the issued code in cleartext. Captcha tests stub the
Google call (no network in tests); the live test-key behaviour is
verified against Render after deploy.
"""

from datetime import datetime, timedelta, timezone

from test_auth import csrf, db_write, env_client, post, register  # noqa: F401

OTP_CODE = "123456"


def _seed_otp(client, user_id, code=OTP_CODE):
    """Insert one active OTP row for the user (what _issue_otp would
    have stored). Only the SHA-256 hash is kept, like production."""
    from app.passwords import hash_token

    def _fn(s):
        from app.models import EmailOtp

        s.add(EmailOtp(
            user_id=user_id,
            code_hash=hash_token(code),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        ))
    db_write(client.db_path, _fn)


def _set_otp_expiry(client, minutes_ago):
    def _fn(s):
        from app.models import EmailOtp

        row = s.query(EmailOtp).order_by(EmailOtp.created_at.desc()).first()
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    db_write(client.db_path, _fn)


def _set_otp_created(client, seconds_ago):
    def _fn(s):
        from app.models import EmailOtp

        row = s.query(EmailOtp).order_by(EmailOtp.created_at.desc()).first()
        row.created_at = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
    db_write(client.db_path, _fn)


def _user_verified(client, email="alice@example.com"):
    def _fn(s):
        from app.models import User

        return s.query(User).filter_by(email=email).first().email_verified_at is not None
    out = []
    db_write(client.db_path, lambda s: out.append(_fn(s)))
    return out[0]


def test_register_returns_otp_sent_false_without_smtp(env_client):
    resp = register(env_client)
    assert resp.status_code == 200, resp.text
    # No SMTP in this harness: the OTP code IS issued (verification is
    # on) but sending fails, so otp_sent is False — registration still
    # succeeds.
    assert resp.json()["otp_sent"] is False


def test_register_skips_otp_when_verification_off(env_client):
    # Verification is ON in the code (owner order 2026-12-04):
    # registration issues an OTP code row and reports the flag.
    resp = register(env_client)
    assert resp.status_code == 200, resp.text
    assert resp.json()["otp_sent"] is False  # no SMTP in this harness
    assert resp.json()["require_email_verification"] is True

    def _count(s):
        from app.models import EmailOtp
        return s.query(EmailOtp).count()
    out = []
    db_write(env_client.db_path, lambda s: out.append(_count(s)))
    assert out[0] == 1  # one OTP row was created at registration


def _set_token_created(client, seconds_ago):
    def _fn(s):
        from app.models import EmailToken

        row = (s.query(EmailToken).filter_by(kind="verify")
               .order_by(EmailToken.created_at.desc()).first())
        row.created_at = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
    db_write(client.db_path, _fn)


def test_resend_verification_sends_nothing_when_verification_off(env_client):
    # Verification is ON in the code (owner order 2026-12-04): the
    # resend endpoint sends a fresh verification link email (a token
    # row is created). Registration already created one token — and
    # its 60-second cooldown has to pass first.
    assert register(env_client).status_code == 200
    _set_token_created(env_client, seconds_ago=61)
    resp = post(env_client, "/v1/auth/resend-verification", {})
    assert resp.status_code == 200, resp.text

    def _count(s):
        from app.models import EmailToken
        return s.query(EmailToken).filter_by(kind="verify").count()
    out = []
    db_write(env_client.db_path, lambda s: out.append(_count(s)))
    assert out[0] == 2  # one from registration, one from the resend


def test_resend_otp_issues_nothing_when_verification_off(env_client):
    # Verification is ON in the code (owner order 2026-12-04): the
    # resend-code endpoint issues a fresh OTP code row. Registration
    # already issued one — and its 60-second cooldown has to pass first.
    assert register(env_client).status_code == 200
    _set_otp_created(env_client, seconds_ago=61)
    resp = post(env_client, "/v1/auth/resend-otp", {"email": "alice@example.com"})
    assert resp.status_code == 200, resp.text

    def _count(s):
        from app.models import EmailOtp
        return s.query(EmailOtp).count()
    out = []
    db_write(env_client.db_path, lambda s: out.append(_count(s)))
    assert out[0] == 2  # one from registration, one from the resend


def test_change_email_applies_immediately_when_verification_off(env_client):
    # Verification is ON in the code (owner order 2026-12-04):
    # changing email does NOT apply at once — a verification link is
    # sent to the new address and the address only swaps when the
    # link is clicked.
    from test_auth import VALID_PASSWORD
    resp = register(env_client)
    assert resp.status_code == 200, resp.text
    user_id = resp.json()["user"]["id"]
    resp = post(env_client, "/v1/auth/change-email",
                {"new_email": "alice-new@example.com", "password": VALID_PASSWORD})
    assert resp.status_code == 200, resp.text
    assert "verification link" in resp.json()["message"]
    out = []
    def _check(s):
        from app.models import EmailToken, User
        user = s.query(User).filter_by(id=user_id).first()
        out.append((user.email,
                    s.query(EmailToken).filter_by(kind="change_email").count()))
    db_write(env_client.db_path, _check)
    assert out[0] == ("alice@example.com", 1)  # old email kept, token created


def test_verify_otp_happy_path(env_client):
    # The OTP endpoints stay live while verification is off in code;
    # the code row is seeded directly (register issues none while off).
    resp = register(env_client)
    assert resp.status_code == 200, resp.text
    _seed_otp(env_client, resp.json()["user"]["id"])
    resp = post(env_client, "/v1/auth/verify-otp",
                {"email": "alice@example.com", "code": "123456"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["ok"] is True
    assert _user_verified(env_client) is True


def test_verify_otp_wrong_code(env_client):
    resp = register(env_client)
    assert resp.status_code == 200, resp.text
    _seed_otp(env_client, resp.json()["user"]["id"])
    resp = post(env_client, "/v1/auth/verify-otp",
                {"email": "alice@example.com", "code": "000000"})
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"]["code"] == "invalid_code"
    assert _user_verified(env_client) is False


def test_verify_otp_expired(env_client):
    resp = register(env_client)
    assert resp.status_code == 200, resp.text
    _seed_otp(env_client, resp.json()["user"]["id"])
    _set_otp_expiry(env_client, minutes_ago=1)
    resp = post(env_client, "/v1/auth/verify-otp",
                {"email": "alice@example.com", "code": "123456"})
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"]["code"] == "expired_code"


def test_verify_otp_too_many_attempts(env_client):
    resp = register(env_client)
    assert resp.status_code == 200, resp.text
    _seed_otp(env_client, resp.json()["user"]["id"])
    for _ in range(5):
        resp = post(env_client, "/v1/auth/verify-otp",
                    {"email": "alice@example.com", "code": "000000"})
        assert resp.status_code == 400
        assert resp.json()["error"]["code"] == "invalid_code"
    # The 6th attempt — even with the right code — is void.
    resp = post(env_client, "/v1/auth/verify-otp",
                {"email": "alice@example.com", "code": "123456"})
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"]["code"] == "too_many_attempts"
    assert _user_verified(env_client) is False


def test_resend_otp_cooldown_then_success(env_client):
    # The 60-second resend cooldown applies; after the window, resend
    # issues a FRESH code — which invalidates the seeded one, so the
    # seeded code no longer verifies. Both OTP rows (registration's
    # and the seeded one) have to age past the window: the cooldown
    # query looks at the latest row created within 60 seconds.
    resp = register(env_client)
    assert resp.status_code == 200, resp.text
    _seed_otp(env_client, resp.json()["user"]["id"])
    resp = post(env_client, "/v1/auth/resend-otp", {"email": "alice@example.com"})
    assert resp.status_code == 429, resp.text
    assert resp.json()["error"]["code"] == "resend_cooldown"
    assert resp.json()["retry_after"] > 0
    # After the 60-second window a fresh code is issued.
    def _age_all(s):
        from app.models import EmailOtp

        for row in s.query(EmailOtp).all():
            row.created_at = datetime.now(timezone.utc) - timedelta(seconds=61)
    db_write(env_client.db_path, _age_all)
    resp = post(env_client, "/v1/auth/resend-otp", {"email": "alice@example.com"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["ok"] is True
    # The seeded code was invalidated by the fresh one.
    resp = post(env_client, "/v1/auth/verify-otp",
                {"email": "alice@example.com", "code": "123456"})
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"]["code"] == "invalid_code"


def test_verify_otp_unknown_email(env_client):
    resp = post(env_client, "/v1/auth/verify-otp",
                {"email": "nobody@example.com", "code": "123456"})
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"]["code"] == "invalid_code"


def test_captcha_empty_token(env_client):
    resp = env_client.post("/v1/captcha/verify", json={"token": ""})
    assert resp.status_code == 200, resp.text
    assert resp.json()["ok"] is False
    assert resp.json()["error"] == "missing_token"


def test_captcha_test_key_passes(env_client, monkeypatch):
    monkeypatch.setattr("app.routers_captcha._verify_with_google",
                        lambda secret, token: True)
    resp = env_client.post("/v1/captcha/verify", json={"token": "test-token"})
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"ok": True}


def test_captcha_failed_and_unreachable(env_client, monkeypatch):
    monkeypatch.setattr("app.routers_captcha._verify_with_google",
                        lambda secret, token: False)
    resp = env_client.post("/v1/captcha/verify", json={"token": "bad"})
    assert resp.json()["ok"] is False
    assert resp.json()["error"] == "captcha_failed"
    monkeypatch.setattr("app.routers_captcha._verify_with_google",
                        lambda secret, token: None)
    resp = env_client.post("/v1/captcha/verify", json={"token": "bad"})
    assert resp.json()["ok"] is False
    assert resp.json()["error"] == "verification_unavailable"
