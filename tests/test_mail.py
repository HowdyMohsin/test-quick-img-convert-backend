"""Resend mail transport: stdlib urllib only, best-effort contract.

No test here touches the network: urllib.request.urlopen is
monkeypatched, and the settings object is stubbed.
"""
import asyncio
import io
import json
import urllib.error
from types import SimpleNamespace

import pytest

from app import mail


class _FakeResponse:
    def __init__(self, body=b'{"id": "test-id"}'):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _stub_settings(monkeypatch, api_key="re_test_key",
                   resend_from="onboarding@resend.dev"):
    monkeypatch.setattr(
        mail, "get_settings",
        lambda: SimpleNamespace(resend_api_key=api_key,
                                resend_from=resend_from),
    )


def test_send_mail_returns_false_without_api_key(monkeypatch):
    _stub_settings(monkeypatch, api_key="")
    assert mail.mail_configured() is False
    assert asyncio.run(mail.send_mail("a@b.c", "Hi", "body")) is False


def test_send_mail_sync_posts_to_resend(monkeypatch):
    _stub_settings(monkeypatch)
    seen = {}

    def fake_urlopen(req, timeout=None):
        seen["url"] = req.full_url
        seen["headers"] = {k.lower(): v for k, v in req.header_items()}
        seen["payload"] = json.loads(req.data.decode("utf-8"))
        return _FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    mail.send_mail_sync("user@example.com", "Subject", "hello", "<b>hello</b>",
                        ("file.pdf", b"%PDF-1.4"))
    assert seen["url"] == "https://api.resend.com/emails"
    assert seen["headers"]["authorization"] == "Bearer re_test_key"
    assert seen["headers"]["content-type"] == "application/json"
    payload = seen["payload"]
    assert payload["from"] == "Quick IMG Convert <onboarding@resend.dev>"
    assert payload["to"] == ["user@example.com"]
    assert payload["subject"] == "Subject"
    assert payload["text"] == "hello"
    assert payload["html"] == "<b>hello</b>"
    assert payload["attachments"][0]["filename"] == "file.pdf"
    assert payload["attachments"][0]["content"] != ""


def test_send_mail_sync_omits_optional_fields(monkeypatch):
    _stub_settings(monkeypatch)
    seen = {}

    def fake_urlopen(req, timeout=None):
        seen["payload"] = json.loads(req.data.decode("utf-8"))
        return _FakeResponse()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    mail.send_mail_sync("user@example.com", "Subject", "hello")
    assert "html" not in seen["payload"]
    assert "attachments" not in seen["payload"]


def test_send_mail_sync_raises_on_http_error(monkeypatch):
    _stub_settings(monkeypatch)

    def boom(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url, 401, "Unauthorized", {},
            io.BytesIO(b'{"message": "bad key"}'))

    monkeypatch.setattr("urllib.request.urlopen", boom)
    with pytest.raises(RuntimeError, match="HTTP 401"):
        mail.send_mail_sync("user@example.com", "Hi", "body")


def test_send_mail_returns_false_on_failure(monkeypatch):
    _stub_settings(monkeypatch)

    def boom(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url, 401, "Unauthorized", {},
            io.BytesIO(b'{"message": "bad key"}'))

    monkeypatch.setattr("urllib.request.urlopen", boom)
    assert asyncio.run(mail.send_mail("user@example.com", "Hi", "body")) is False


def test_send_mail_returns_true_on_success(monkeypatch):
    _stub_settings(monkeypatch)
    monkeypatch.setattr("urllib.request.urlopen",
                        lambda req, timeout=None: _FakeResponse())
    assert mail.mail_configured() is True
    assert asyncio.run(mail.send_mail("user@example.com", "Hi", "body")) is True
