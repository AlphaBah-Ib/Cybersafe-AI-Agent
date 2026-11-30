"""Parser des journaux JSON de Caddy (SOC-304), sur des lignes au format reel de
Caddy 2 : acces, erreurs TLS, JSON invalide, ligne tronquee, masquage."""
import json
import logging

import pytest

from cybersafe_agent.parser import line_to_event
from cybersafe_agent.parsers import caddy
from cybersafe_agent.parsers.caddy import (line_to_event_access, line_to_event_error, redact_query,
                                           redact_uri)

SRC = "/srv/coffres/caddy/data/logs/access.log"

# Ligne d'acces Caddy 2 (format json par defaut : ts en secondes, duration en secondes).
ACCESS_LOGIN = json.dumps({
    "level": "info", "ts": 1796137200.123456, "logger": "http.log.access.log0",
    "msg": "handled request",
    "request": {
        "remote_ip": "203.0.113.7", "remote_port": "51234", "client_ip": "203.0.113.7",
        "proto": "HTTP/2.0", "method": "POST", "host": "v-k3x9.coffres.cybersafe-ai.com",
        "uri": "/identity/connect/token",
        "headers": {
            "User-Agent": ["Bitwarden_CLI/2026.10.0"],
            "Content-Type": ["application/x-www-form-urlencoded"],
            "Cookie": ["VW_SESSION=cookie-secret-123"],
            "Authorization": ["Bearer bearer-secret-456"],
            "Device-Type": ["8"],
        },
        "tls": {"resumed": False, "version": 772, "cipher_suite": 4865, "proto": "h2",
                "server_name": "v-k3x9.coffres.cybersafe-ai.com"},
    },
    "bytes_read": 312, "user_id": "", "duration": 0.004213, "size": 96, "status": 400,
    "resp_headers": {"Set-Cookie": ["VW_REFRESH=setcookie-secret-789"],
                     "Content-Type": ["application/json"]},
})

ACCESS_HUB = json.dumps({
    "level": "info", "ts": 1796137201.5, "logger": "http.log.access.log0", "msg": "handled request",
    "request": {
        "remote_ip": "10.0.0.2", "client_ip": "198.51.100.20", "proto": "HTTP/1.1", "method": "GET",
        "host": "v-k3x9.coffres.cybersafe-ai.com",
        "uri": "/notifications/hub?id=abc&access_token=eyJhbGciOiJSUzI1NiJ9.hub-secret.sig",
        "headers": {"User-Agent": ["Mozilla/5.0"],
                    "Referer": ["https://v-k3x9.coffres.cybersafe-ai.com/#/vault?code=ref-secret&x=1"]},
        "tls": {"version": 771, "server_name": "v-k3x9.coffres.cybersafe-ai.com"},
    },
    "duration": 12.5, "size": 0, "status": 101, "resp_headers": {},
})

TLS_RENEW_ERROR = json.dumps({
    "level": "error", "ts": 1796137300.0, "logger": "tls.renew",
    "msg": "could not get certificate from issuer",
    "identifier": "v-k3x9.coffres.cybersafe-ai.com",
    "issuer": "acme-v02.api.letsencrypt.org-directory",
    "error": "HTTP 429 urn:ietf:params:acme:error:rateLimited - too many certificates",
})

TLS_OBTAIN_INFO = json.dumps({
    "level": "info", "ts": 1796137400.0, "logger": "tls.obtain", "msg": "certificate obtained successfully",
    "identifier": "v-k3x9.coffres.cybersafe-ai.com",
})

SECRETS = ("cookie-secret-123", "bearer-secret-456", "setcookie-secret-789", "hub-secret", "ref-secret")


@pytest.fixture(autouse=True)
def _reset():
    caddy.reset_stats()
    yield
    caddy.reset_stats()


# ── Acces : normalisation ────────────────────────────────────────────────────
def test_access_line_is_normalized_like_nginx():
    ev = line_to_event_access(ACCESS_LOGIN, SRC)
    p = ev["parsed"]
    assert ev["source"] == "access.log"
    assert ev["event_type"] == "caddy_4xx" and ev["severity"] == "medium"
    assert p["ip"] == "203.0.113.7"
    assert p["method"] == "POST"
    assert p["host"] == "v-k3x9.coffres.cybersafe-ai.com"
    assert p["path"] == "/identity/connect/token"
    assert p["status"] == 400
    assert p["size"] == 96 and p["bytes"] == 96
    assert p["duration_ms"] == pytest.approx(4.213)
    assert p["user_agent"] == "Bitwarden_CLI/2026.10.0"
    assert p["tls_version"] == "TLSv1.3"
    assert p["protocol"] == "HTTP/2.0"
    assert ev["ts"] == p["caddy_time"] and ev["ts"].endswith("+00:00")
    assert ev["ts"].startswith("2026-")


def test_client_ip_preferred_over_remote_ip():
    ev = line_to_event_access(ACCESS_HUB, SRC)
    assert ev["parsed"]["ip"] == "198.51.100.20"
    assert ev["parsed"]["tls_version"] == "TLSv1.2"
    assert ev["event_type"] == "caddy_access"


@pytest.mark.parametrize("status,etype,sev", [
    (200, "caddy_access", "info"), (401, "caddy_access_denied", "high"),
    (404, "caddy_404", "low"), (502, "caddy_5xx", "high"),
])
def test_status_mapping(status, etype, sev):
    obj = json.loads(ACCESS_LOGIN)
    obj["status"] = status
    ev = line_to_event_access(json.dumps(obj), SRC)
    assert (ev["event_type"], ev["severity"]) == (etype, sev)


def test_iso_timestamp_and_string_duration_are_supported():
    obj = json.loads(ACCESS_LOGIN)
    obj["ts"] = "2026-11-30T19:00:00.5Z"
    obj["duration"] = "1.5ms"
    p = line_to_event_access(json.dumps(obj), SRC)["parsed"]
    assert p["caddy_time"] == "2026-11-30T19:00:00.500000+00:00"
    assert p["duration_ms"] == 1.5


# ── Securite : rien de sensible ne sort ─────────────────────────────────────
@pytest.mark.parametrize("line", [ACCESS_LOGIN, ACCESS_HUB])
def test_no_cookie_token_or_authorization_in_event(line):
    blob = json.dumps(line_to_event_access(line, SRC))
    for secret in SECRETS:
        assert secret not in blob
    for header in ("Cookie", "Authorization", "Set-Cookie", "resp_headers", "Content-Type"):
        assert header not in blob


def test_access_token_in_url_is_redacted():
    ev = line_to_event_access(ACCESS_HUB, SRC)
    assert ev["parsed"]["path"] == "/notifications/hub?id=abc&access_token=REDACTED"
    assert "access_token=REDACTED" in ev["raw"]
    assert ev["parsed"]["referer"] == "https://v-k3x9.coffres.cybersafe-ai.com/"


def test_raw_is_rebuilt_from_clean_fields_only():
    raw = line_to_event_access(ACCESS_LOGIN, SRC)["raw"]
    assert not raw.startswith("{")
    assert "203.0.113.7" in raw and "/identity/connect/token" in raw


@pytest.mark.parametrize("query,expected", [
    ("access_token=abc", "access_token=REDACTED"),
    ("ACCESS_TOKEN=abc&x=1", "ACCESS_TOKEN=REDACTED&x=1"),
    ("Token=a&Code=b&KEY=c&password=d&Secret=e&email=f%40g.com",
     "Token=REDACTED&Code=REDACTED&KEY=REDACTED&password=REDACTED&Secret=REDACTED&email=REDACTED"),
    ("%61ccess_token=abc", "%61ccess_token=REDACTED"),
    ("page=2&sort=asc", "page=2&sort=asc"),
    ("token", "token"),
    ("tokenizer=1&mykey=2", "tokenizer=1&mykey=2"),
])
def test_redact_query(query, expected):
    assert redact_query(query) == expected


def test_redact_uri_drops_fragment_and_keeps_path():
    assert redact_uri("/a/b?token=x#frag") == "/a/b?token=REDACTED"
    assert redact_uri("/plain") == "/plain"


# ── Filtrage par logger, lignes invalides ───────────────────────────────────
def test_other_logger_is_ignored_by_caddy_access():
    assert line_to_event_access(TLS_RENEW_ERROR, SRC) is None
    assert caddy.STATS["other_logger"] == 1
    assert caddy.STATS["invalid"] == 0


@pytest.mark.parametrize("bad", [
    '{"level":"info","ts":1796137200.1,"logger":"http.log.access","request":{"uri":"/a',  # tronquee
    "not json at all",
    "[1, 2, 3]",
    "",
    '{"logger": "http.log.access", "x": "' + "a" * 70000 + '"}',
])
def test_invalid_lines_are_counted_and_never_logged(bad, caplog):
    caplog.set_level(logging.DEBUG)
    assert line_to_event_access(bad, SRC) is None
    assert caddy.STATS["invalid"] == 1
    assert "/a" not in caplog.text and "not json" not in caplog.text


def test_invalid_counter_logs_without_content(caplog):
    caplog.set_level(logging.WARNING)
    line_to_event_access('{"secret-value": ', SRC)
    assert "1 ligne(s) JSON invalide(s)" in caplog.text
    assert "secret-value" not in caplog.text


# ── caddy_error ─────────────────────────────────────────────────────────────
def test_tls_renewal_error_is_high():
    ev = line_to_event_error(TLS_RENEW_ERROR, "/srv/coffres/caddy/data/logs/caddy.log")
    assert ev["event_type"] == "caddy_tls_renewal_failed"
    assert ev["severity"] == "high"
    p = ev["parsed"]
    assert p["logger"] == "tls.renew" and p["level"] == "error"
    assert p["identifiers"] == ["v-k3x9.coffres.cybersafe-ai.com"]
    assert "rateLimited" in p["error"]
    assert ev["ts"].startswith("2026-")


def test_tls_success_is_info():
    ev = line_to_event_error(TLS_OBTAIN_INFO, SRC)
    assert (ev["event_type"], ev["severity"]) == ("caddy_info", "info")


def test_non_tls_error_is_not_a_renewal_failure():
    ev = line_to_event_error(json.dumps({"level": "error", "ts": 1.0, "logger": "http.handlers.reverse_proxy",
                                         "msg": "dial tcp: connection refused"}), SRC)
    assert (ev["event_type"], ev["severity"]) == ("caddy_error", "medium")


def test_caddy_error_ignores_access_lines_and_unknown_fields():
    assert line_to_event_error(ACCESS_LOGIN, SRC) is None
    obj = json.loads(TLS_RENEW_ERROR)
    obj["request"] = {"headers": {"Authorization": ["Bearer leak"]}}
    blob = json.dumps(line_to_event_error(json.dumps(obj), SRC))
    assert "leak" not in blob


# ── Routage par la facade (sources: type: caddy_access / caddy_error) ───────
def test_facade_routes_caddy_types():
    assert line_to_event(ACCESS_LOGIN, SRC, "caddy_access")["event_type"] == "caddy_4xx"
    assert line_to_event(TLS_RENEW_ERROR, SRC, "caddy_error")["event_type"] == "caddy_tls_renewal_failed"
    assert line_to_event("broken", SRC, "caddy_access") is None


def test_config_accepts_caddy_types():
    from cybersafe_agent.config import LogSource
    src = LogSource.from_yaml_item({"path": SRC, "type": "caddy_access"})
    assert (src.path, src.type) == (SRC, "caddy_access")
