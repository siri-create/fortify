"""These tests use a fake reply, so they never contact the real service."""

import pytest
import requests

from fortify.core import breach

# SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
PREFIX = "5BAA6"
SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"


class FakeReply:
    def __init__(self, text="", status_code=200):
        self.text = text
        self.status_code = status_code


@pytest.fixture
def fake_api(monkeypatch):
    calls = []

    def install(reply):
        def fake_get(url, **kwargs):
            calls.append((url, kwargs))
            if isinstance(reply, Exception):
                raise reply
            return reply
        monkeypatch.setattr(breach.requests, "get", fake_get)
        return calls
    return install


def test_split_hash():
    assert breach.split_hash("password") == (PREFIX, SUFFIX)


def test_breached_password(fake_api):
    fake_api(FakeReply(f"{'0' * 35}:3\r\n{SUFFIX}:42\r\n"))
    assert breach.check("password") == {"breached": True, "count": 42, "sent": PREFIX}


def test_password_not_in_reply(fake_api):
    fake_api(FakeReply(f"{'0' * 35}:3"))
    assert breach.check("password")["breached"] is False


def test_padding_line_is_not_a_breach(fake_api):
    fake_api(FakeReply(f"{SUFFIX}:0"))
    assert breach.check("password")["breached"] is False


def test_only_five_characters_are_sent(fake_api):
    calls = fake_api(FakeReply(""))
    breach.check("password")
    url, kwargs = calls[0]
    assert url == f"https://api.pwnedpasswords.com/range/{PREFIX}"
    assert SUFFIX not in str(calls) and "password'" not in str(kwargs)
    assert kwargs["headers"]["Add-Padding"] == "true"
    assert kwargs["timeout"]


@pytest.mark.parametrize("reply", [
    requests.ConnectionError(), requests.Timeout(), FakeReply("", 503),
    FakeReply(f"{SUFFIX}:not-a-number"),
])
def test_failure_is_an_error_not_a_pass(fake_api, reply):
    fake_api(reply)
    with pytest.raises(breach.BreachCheckError):
        breach.check("password")
