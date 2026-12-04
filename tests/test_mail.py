"""Dual mail transport tests (SMTP + Resend), settings from the admin panel.

Email settings live ONLY in the site_settings table (admin panel); mail
never reads SMTP_*/RESEND_* from the environment. ONE provider is
active at a time (email_provider, default "smtp") and mail goes through
that provider only — there is no fallback to the other transport.

No test here touches the network: urllib.request.urlopen and smtplib
are monkeypatched, and load_email_settings runs against a throwaway
in-memory SQLite database.
"""

import asyncio
import io
import json
import logging
import smtplib
import urllib.error

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app import mail
from app.models import Base, SiteSetting

RESEND_SETTINGS = {
    "smtp_host": "smtp.gmail.com",
    "smtp_port": 587,
    "smtp_user": "owner@example.com",
    "smtp_password": "app-password",
    "smtp_from": "owner@example.com",
    "smtp_use_tls": True,
    "resend_api_key": "re_test_123",
    "resend_from": "onboarding@resend.dev",
    "email_provider": "resend",
}

SMTP_ONLY = {**RESEND_SETTINGS, "resend_api_key": "", "email_provider": "smtp"}


class _FakeResponse:
    def __init__(self, body=b'{"id": "test-id"}'):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeSMTP:
    instances: list = []

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.tls_started = False
        self.logged_in = None
        self.sent = None
        type(self).instances.append(self)

    def ehlo(self):
        return None

    def starttls(self):
        self.tls_started = True

    def login(self, user, password):
        self.logged_in = (user, password)

    def send_message(self, msg):
        self.sent = msg

    def quit(self):
        return None


@pytest.fixture(autouse=True)
def _clear_smtp_instances():
    _FakeSMTP.instances.clear()
    yield
    _FakeSMTP.instances.clear()


async def _load(rows: dict) -> dict:
    """load_email_settings against a throwaway in-memory database."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                lambda c: Base.metadata.tables["site_settings"].create(c))
        maker = async_sessionmaker(engine, expire_on_commit=False)
        async with maker() as session:
            for key, value in rows.items():
                session.add(SiteSetting(key=key, value=value))
            await session.commit()
        async with maker() as session:
            return await mail.load_email_settings(session)
    finally:
        await engine.dispose()


# ------------------------------------------------------------------ routing

def test_mail_via_resend_when_active():
    assert mail.mail_via(RESEND_SETTINGS) == "resend"
    assert mail.mail_configured(RESEND_SETTINGS) is True


def test_mail_via_smtp_without_resend_key():
    assert mail.mail_via(SMTP_ONLY) == "smtp"
    assert mail.mail_configured(SMTP_ONLY) is True


def test_mail_via_smtp_ignores_resend_key_when_smtp_active():
    # One active provider: a set Resend key does NOT make mail go via
    # Resend while SMTP is the active provider.
    assert mail.mail_via({**RESEND_SETTINGS, "email_provider": "smtp"}) == "smtp"


def test_mail_via_none_when_resend_active_without_key():
    # Resend active but no key: the send is unconfigured — there is NO
    # fallback to the fully-configured SMTP settings.
    assert mail.mail_via({**SMTP_ONLY, "email_provider": "resend"}) is None
    assert mail.mail_configured({**SMTP_ONLY, "email_provider": "resend"}) is False


def test_mail_via_none_when_unconfigured():
    assert mail.mail_via({}) is None
    assert mail.mail_via(None) is None
    assert mail.mail_configured({}) is False
    assert mail.mail_configured() is False
    assert mail.mail_via({**SMTP_ONLY, "smtp_host": ""}) is None


def test_send_mail_returns_false_when_unconfigured():
    assert asyncio.run(mail.send_mail("a@b.c", "Hi", "body")) is False
    assert asyncio.run(
        mail.send_mail("a@b.c", "Hi", "body", email_settings={})) is False


def test_send_mail_smtp_active_ignores_resend_key(monkeypatch):
    # Provider smtp + a Resend key set: SMTP sends, Resend is never hit.
    calls = []

    def _recording_urlopen(req, timeout=None):
        calls.append(req)
        return _FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", _recording_urlopen)
    monkeypatch.setattr("smtplib.SMTP", _FakeSMTP)
    monkeypatch.setattr("smtplib.SMTP_SSL", _FakeSMTP)
    assert asyncio.run(mail.send_mail(
        "user@example.com", "Hi", "body",
        email_settings={**RESEND_SETTINGS, "email_provider": "smtp"})) is True
    assert len(_FakeSMTP.instances) == 1
    assert calls == []


def test_send_mail_resend_active_without_key_fails_without_smtp_fallback(monkeypatch):
    # Provider resend + no key: the send fails, and the configured
    # SMTP settings are NOT used as a fallback.
    def _boom_urlopen(req, timeout=None):
        raise AssertionError("Resend must not be called without a key")

    monkeypatch.setattr("urllib.request.urlopen", _boom_urlopen)
    monkeypatch.setattr("smtplib.SMTP", _FakeSMTP)
    monkeypatch.setattr("smtplib.SMTP_SSL", _FakeSMTP)
    assert asyncio.run(mail.send_mail(
        "user@example.com", "Hi", "body",
        email_settings={**SMTP_ONLY, "email_provider": "resend"})) is False
    assert _FakeSMTP.instances == []


# ------------------------------------------------------------------ Resend

def test_send_mail_sync_posts_to_resend(monkeypatch):
    seen = {}

    def fake_urlopen(req, timeout=None):
        seen["url"] = req.full_url
        seen["headers"] = {k.lower(): v for k, v in req.header_items()}
        seen["payload"] = json.loads(req.data.decode("utf-8"))
        return _FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    mail.send_mail_sync("user@example.com", "Subject", "hello", "<b>hello</b>",
                        ("file.pdf", b"%PDF-1.4"),
                        email_settings=RESEND_SETTINGS)
    assert seen["url"] == "https://api.resend.com/emails"
    assert seen["headers"]["authorization"] == "Bearer re_test_123"
    assert seen["headers"]["content-type"] == "application/json"
    payload = seen["payload"]
    assert payload["from"] == "Quick IMG Convert <onboarding@resend.dev>"
    assert payload["to"] == ["user@example.com"]
    assert payload["subject"] == "Subject"
    assert payload["text"] == "hello"
    assert payload["html"] == "<b>hello</b>"
    assert payload["attachments"][0]["filename"] == "file.pdf"
    assert payload["attachments"][0]["content"] != ""


def test_send_mail_sync_resend_sends_user_agent(monkeypatch):
    # Resend rejects API calls with 403 error code 1010 when the request
    # has no valid User-Agent, so the call must carry a product agent
    # instead of urllib's Python-urllib default.
    seen = {}

    def fake_urlopen(req, timeout=None):
        seen["headers"] = {k.lower(): v for k, v in req.header_items()}
        return _FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    mail.send_mail_sync("user@example.com", "Subject", "hello",
                        email_settings=RESEND_SETTINGS)
    assert seen["headers"]["user-agent"] == "Quick-IMG-Convert/1.0"
    assert "python-urllib" not in seen["headers"]["user-agent"].lower()


def test_send_mail_sync_resend_omits_optional_fields(monkeypatch):
    seen = {}

    def fake_urlopen(req, timeout=None):
        seen["payload"] = json.loads(req.data.decode("utf-8"))
        return _FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    mail.send_mail_sync("user@example.com", "Subject", "hello",
                        email_settings=RESEND_SETTINGS)
    assert "html" not in seen["payload"]
    assert "attachments" not in seen["payload"]


def test_send_mail_sync_resend_raises_on_http_error(monkeypatch):
    def boom(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url, 401, "Unauthorized", {},
            io.BytesIO(b'{"message": "bad key"}'))

    monkeypatch.setattr("urllib.request.urlopen", boom)
    with pytest.raises(RuntimeError, match="HTTP 401"):
        mail.send_mail_sync("user@example.com", "Hi", "body",
                            email_settings=RESEND_SETTINGS)


def test_send_mail_resend_failure_returns_false(monkeypatch):
    def boom(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url, 401, "Unauthorized", {},
            io.BytesIO(b'{"message": "bad key"}'))

    monkeypatch.setattr("urllib.request.urlopen", boom)
    assert asyncio.run(mail.send_mail("user@example.com", "Hi", "body",
                                      email_settings=RESEND_SETTINGS)) is False


def test_send_mail_resend_success_returns_true(monkeypatch):
    monkeypatch.setattr("urllib.request.urlopen",
                        lambda req, timeout=None: _FakeResponse())
    assert mail.mail_configured(RESEND_SETTINGS) is True
    assert asyncio.run(mail.send_mail("user@example.com", "Hi", "body",
                                      email_settings=RESEND_SETTINGS)) is True


# ------------------------------------------------------------------ SMTP

def test_send_mail_sync_smtp_starttls_and_login(monkeypatch):
    monkeypatch.setattr("smtplib.SMTP", _FakeSMTP)
    monkeypatch.setattr("smtplib.SMTP_SSL", _FakeSMTP)
    mail.send_mail_sync("user@example.com", "Subject", "hello", "<b>hello</b>",
                        email_settings=SMTP_ONLY)
    assert len(_FakeSMTP.instances) == 1
    server = _FakeSMTP.instances[0]
    assert (server.host, server.port) == ("smtp.gmail.com", 587)
    assert server.tls_started is True
    assert server.logged_in == ("owner@example.com", "app-password")
    assert server.sent["From"] == "Quick IMG Convert <owner@example.com>"
    assert server.sent["To"] == "user@example.com"
    assert server.sent["Subject"] == "Subject"
    assert "hello" in server.sent.get_body(("plain",)).get_content()


class _FakeSMTP_SSL(_FakeSMTP):
    """Distinct subclass so the 465 test can prove SMTP_SSL was used."""


def test_send_mail_sync_smtp_ssl_on_465(monkeypatch):
    ssl_only = {**SMTP_ONLY, "smtp_port": 465}
    monkeypatch.setattr("smtplib.SMTP", _FakeSMTP)
    monkeypatch.setattr("smtplib.SMTP_SSL", _FakeSMTP_SSL)
    mail.send_mail_sync("user@example.com", "Subject", "hello",
                        email_settings=ssl_only)
    assert len(_FakeSMTP.instances) == 1
    # Implicit TLS: the SMTP_SSL class is used and no STARTTLS happens.
    assert isinstance(_FakeSMTP.instances[0], _FakeSMTP_SSL)
    assert _FakeSMTP.instances[0].port == 465
    assert _FakeSMTP.instances[0].tls_started is False


def test_send_mail_sync_smtp_no_starttls_when_disabled(monkeypatch):
    no_tls = {**SMTP_ONLY, "smtp_use_tls": False}
    monkeypatch.setattr("smtplib.SMTP", _FakeSMTP)
    monkeypatch.setattr("smtplib.SMTP_SSL", _FakeSMTP)
    mail.send_mail_sync("user@example.com", "Subject", "hello",
                        email_settings=no_tls)
    assert _FakeSMTP.instances[0].tls_started is False


def test_send_mail_sync_smtp_raises_when_host_missing():
    with pytest.raises(RuntimeError, match="not configured"):
        mail.send_mail_sync("user@example.com", "Hi", "body",
                            email_settings={"smtp_host": "", "smtp_from": "a@b.c"})


# ------------------------------------------------------- settings loading

def test_send_mail_resend_failure_logs_full_error(caplog, monkeypatch):
    # A Resend 403 (e.g. the testing-limit validation) must be
    # diagnosable from the server logs alone: the log record carries
    # the provider, the HTTP status, the provider's error text, the
    # recipient and the template key — while the send still returns
    # False and the user-facing message stays generic.
    def boom(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url, 403, "Forbidden", {},
            io.BytesIO(b'{"message": "You can only send testing emails '
                       b'to your own email address"}'))

    monkeypatch.setattr("urllib.request.urlopen", boom)
    with caplog.at_level(logging.ERROR, logger="app.mail"):
        result = asyncio.run(mail.send_mail(
            "user@example.com", "Hi", "body",
            email_settings=RESEND_SETTINGS, template_key="test_email"))
    assert result is False
    errors = [r for r in caplog.records
              if r.levelno == logging.ERROR and r.name == "app.mail"]
    assert errors, "expected an ERROR log record for the failed send"
    text = errors[-1].getMessage()
    assert "resend" in text
    assert "403" in text
    assert "You can only send testing emails" in text
    assert "user@example.com" in text
    assert "test_email" in text
    # The traceback is attached (exc_info), so the Render log shows
    # where the failure came from.
    assert errors[-1].exc_info is not None


def test_send_mail_smtp_failure_logs_full_error(caplog, monkeypatch):
    class _FailingSMTP(_FakeSMTP):
        def send_message(self, msg):
            raise smtplib.SMTPException(
                "SMTP error (550): mailbox unavailable")

    monkeypatch.setattr("smtplib.SMTP", _FailingSMTP)
    monkeypatch.setattr("smtplib.SMTP_SSL", _FailingSMTP)
    with caplog.at_level(logging.ERROR, logger="app.mail"):
        result = asyncio.run(mail.send_mail(
            "user@example.com", "Hi", "body",
            email_settings=SMTP_ONLY, template_key="verify_otp"))
    assert result is False
    errors = [r for r in caplog.records
              if r.levelno == logging.ERROR and r.name == "app.mail"]
    assert errors
    text = errors[-1].getMessage()
    assert "smtp" in text
    assert "550" in text
    assert "user@example.com" in text
    assert "verify_otp" in text
    assert errors[-1].exc_info is not None


def test_send_mail_not_configured_logs_error(caplog):
    with caplog.at_level(logging.ERROR, logger="app.mail"):
        result = asyncio.run(mail.send_mail("a@b.c", "Hi", "body"))
    assert result is False
    errors = [r for r in caplog.records
              if r.levelno == logging.ERROR and r.name == "app.mail"]
    assert errors
    assert "not configured" in errors[-1].getMessage()


def test_send_mail_success_logs_no_error(caplog, monkeypatch):
    monkeypatch.setattr("urllib.request.urlopen",
                        lambda req, timeout=None: _FakeResponse())
    with caplog.at_level(logging.ERROR, logger="app.mail"):
        result = asyncio.run(mail.send_mail(
            "user@example.com", "Hi", "body",
            email_settings=RESEND_SETTINGS, template_key="test_email"))
    assert result is True
    assert [r for r in caplog.records if r.name == "app.mail"] == []


def test_load_email_settings_reads_db_rows():
    settings = asyncio.run(_load({
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "smtp_user": "owner@example.com",
        "smtp_password": "secret",
        "smtp_from": "owner@example.com",
        "smtp_use_tls": True,
        "resend_api_key": "re_test_123",
        "resend_from": "noreply@example.com",
        "email_provider": "resend",
    }))
    assert settings["smtp_host"] == "smtp.gmail.com"
    assert settings["smtp_port"] == 587
    assert settings["resend_api_key"] == "re_test_123"
    assert settings["resend_from"] == "noreply@example.com"
    assert settings["email_provider"] == "resend"
    assert mail.mail_via(settings) == "resend"


def test_load_email_settings_defaults():
    settings = asyncio.run(_load({}))
    assert settings["smtp_port"] == 587
    assert settings["smtp_use_tls"] is True
    assert settings["resend_from"] == mail.DEFAULT_RESEND_FROM
    assert settings["email_provider"] == "smtp"
    assert mail.mail_via(settings) is None


def test_load_email_settings_invalid_provider_defaults_to_smtp():
    settings = asyncio.run(_load({"email_provider": "ses"}))
    assert settings["email_provider"] == "smtp"


def test_load_email_settings_reuses_old_smtp_rows():
    # Rows stored before the 909a69c cleanup (plain values, port as
    # int) keep working with no migration.
    settings = asyncio.run(_load({
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "smtp_user": "quickimgconvert@gmail.com",
        "smtp_password": "old-app-password",
        "smtp_from": "quickimgconvert@gmail.com",
    }))
    assert mail.mail_via(settings) == "smtp"
    assert settings["email_provider"] == "smtp"
    assert settings["smtp_use_tls"] is True
