import logging
import re

import pytest

from fortify import create_app
from fortify.core import attacks, breach
from fortify.security import limiter

ROUTES = ["/api/analyze", "/api/attack", "/api/hash", "/api/breach", "/api/defence"]
SECRET = "Zebra-Quilt-1987-xyz"


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(breach, "check", lambda password: {
        "breached": False, "count": 0, "sent": breach.split_hash(password)[0]})
    # A two-word list keeps these tests quick. test_attacks.py uses the full list.
    monkeypatch.setattr(attacks, "load_words", lambda: ("password", "dragon"))
    app = create_app({"TESTING": True, "PROPAGATE_EXCEPTIONS": False})
    limiter.reset()          # counts would otherwise carry over between tests
    return app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def post(client):
    """POST as the real page does, with the CSRF token from the page."""
    page = client.get("/").get_data(as_text=True)
    token = re.search(r'name="csrf-token" content="([^"]+)"', page).group(1)

    def send(url, password=SECRET, **kwargs):
        body = {"password": password}
        if url.endswith("/defence"):
            body.update(rate_per_min=10, threshold=5, minutes=15)
        kwargs.setdefault("json", body)
        return client.post(url, headers={"X-CSRFToken": token}, **kwargs)
    return send


def test_page_loads(client):
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("url", ROUTES)
def test_routes_work_with_token(post, url):
    assert post(url).status_code == 200


@pytest.mark.parametrize("url", ROUTES)
def test_csrf_token_required(client, url):
    assert client.post(url, json={"password": SECRET}).status_code == 400


@pytest.mark.parametrize("url", ROUTES)
def test_password_cannot_go_in_url(client, url):
    assert client.get(f"{url}?password=abc").status_code == 405


@pytest.mark.parametrize("url", ROUTES)
@pytest.mark.parametrize("body", [{}, [], {"password": ""}, {"password": 123}, {"password": None},
                                  {"password": "a" * 73}, {"password": "é" * 37},
                                  {"password": "\ud800"}])
def test_bad_input_rejected(post, url, body):
    response = post(url, json=body)
    assert response.status_code == 400
    assert response.get_json()["error"]


def test_longest_password_accepted(post):
    for url in ROUTES:
        assert post(url, "a" * 72).status_code == 200


def test_not_json_rejected(post):
    assert post("/api/analyze", json=None, data="password=abc").status_code == 415


def test_huge_body_rejected(post):
    assert post("/api/analyze", "a" * 5000).status_code == 413


def test_rate_limit(post):
    codes = [post("/api/breach").status_code for _ in range(11)]
    assert codes == [200] * 10 + [429]


def test_security_headers_on_success_and_error(client):
    for response in (client.get("/"), client.get("/missing"), client.post("/api/analyze")):
        assert "default-src 'none'" in response.headers["Content-Security-Policy"]
        assert "unsafe-inline" not in response.headers["Content-Security-Policy"]
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Cache-Control"] == "no-store"


def test_session_cookie_flags(client):
    cookie = client.get("/").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_unknown_host_rejected(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_debug_off_by_default(app):
    assert app.debug is False


@pytest.mark.parametrize("url", ROUTES)
def test_password_never_logged_or_returned(post, caplog, url):
    caplog.set_level(logging.DEBUG)
    response = post(url)
    assert SECRET not in caplog.text
    assert SECRET not in response.get_data(as_text=True)
    assert SECRET not in str(response.headers)


def test_crash_does_not_reveal_details(post, monkeypatch):
    def crash(_password):
        raise RuntimeError("internal detail")
    monkeypatch.setattr("fortify.core.analyzer.analyze", crash)
    response = post("/api/analyze")
    assert response.status_code == 500
    assert "internal detail" not in response.get_data(as_text=True)


def test_failed_breach_check_is_not_reported_as_safe(post, monkeypatch):
    def fail(_password):
        raise breach.BreachCheckError
    monkeypatch.setattr(breach, "check", fail)
    response = post("/api/breach")
    assert response.status_code == 502
    assert "unknown" in response.get_json()["error"]


def test_passphrase_route(post):
    response = post("/api/passphrase", json={"words": 6})
    assert response.status_code == 200
    assert response.get_json()["word_count"] == 6


@pytest.mark.parametrize("body", [{}, [], {"words": 3}, {"words": 8}, {"words": "6"},
                                  {"words": 6.0}, {"words": True}, {"words": None},
                                  {"words": 6, "letters": 3}, {"words": 6, "letters": "5"},
                                  {"words": 6, "letters": True}, {"words": 6, "number": "yes"}])
def test_bad_passphrase_options_rejected(post, body):
    assert post("/api/passphrase", json=body).status_code == 400


def test_passphrase_needs_csrf_token(client):
    assert client.post("/api/passphrase", json={"words": 6}).status_code == 400


def test_passphrase_never_logged(post, caplog):
    caplog.set_level(logging.DEBUG)
    made = post("/api/passphrase", json={"words": 6}).get_json()["passphrase"]
    assert made not in caplog.text


def test_passphrase_options_reach_the_generator(post):
    options = {"words": 4, "letters": 5, "capitals": True, "number": True, "symbol": True}
    made = post("/api/passphrase", json=options).get_json()["passphrase"]
    assert len(made) == 4 * 5 + 3 + 2       # letters, hyphens, then a digit and a symbol


def test_defence_options_reach_the_simulator(post):
    body = {"password": SECRET, "two_factor": True, "rate_per_min": 10,
            "threshold": 5, "minutes": 15}
    assert post("/api/defence", json=body).get_json()["defended"]["blocked"] is True


@pytest.mark.parametrize("body", [
    {"password": SECRET, "rate_per_min": 0, "threshold": 5, "minutes": 15},
    {"password": SECRET, "rate_per_min": 10, "threshold": 5, "minutes": 15, "two_factor": "yes"},
    {"password": SECRET, "rate_per_min": 10, "threshold": 5, "minutes": 15, "lockout": 1},
    {"password": SECRET, "rate_per_min": 10, "threshold": 0, "minutes": 15},
])
def test_bad_defence_options_rejected(post, body):
    assert post("/api/defence", json=body).status_code == 400
