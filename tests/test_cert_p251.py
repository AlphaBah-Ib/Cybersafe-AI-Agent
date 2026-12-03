# -*- coding: utf-8 -*-
"""
[CERT04] patch 251 : messages ACME clairs, controle prealable de la configuration,
dossier de certificat vide supprime, audit sur une ligne.
    python3 -m pytest tests/test_cert_p251.py -v
"""
import logging
import os

import pytest

from cybersafe_agent import cert_acme, cert_apply, cert_store, cert_webconf as wc

LEGO_DNS = (
    "2026-12-03T14:59:31Z INFO  Obtaining bundled SAN certificate given a CSR.\n"
    "2026-12-03T14:59:39Z ERROR Error error=\"obtain certificate: resolver: one or more "
    "domains had a problem: [certtest-nodns.example.com: invalid authorization: acme: error: "
    "400 :: urn:ietf:params:acme:error:dns :: DNS problem: NXDOMAIN looking up A]\"\n")
LEGO_CONN = (
    "ERROR Error error=\"[certtest3.example.com: invalid authorization: acme: error: 400 :: "
    "urn:ietf:params:acme:error:connection :: 51.15.130.71: Timeout during connect "
    "(likely firewall problem)]\"")


def test_dns_failure_is_explained():
    msg = cert_acme.explain_failure(LEGO_DNS, ["fallback.example.com"])
    assert msg.startswith("ACME_DNS: Le domaine certtest-nodns.example.com")
    assert "enregistrement A" in msg and "Detail technique : urn:ietf:params:acme:error:dns" in msg
    assert "\n" not in msg and "2026-12-03T14:59:31Z" not in msg


def test_connection_failure_is_explained():
    msg = cert_acme.explain_failure(LEGO_CONN, [])
    assert msg.startswith("ACME_CONNECTION:") and "port 80" in msg
    assert "certtest3.example.com" in msg


def test_unknown_failure_keeps_one_line_detail():
    msg = cert_acme.explain_failure("line 1\nERROR something odd\nmore", ["a.example.com"])
    assert msg.startswith("ACME_FAILED:") and "\n" not in msg and "something odd" in msg


def test_domain_fallback_uses_hostnames():
    msg = cert_acme.explain_failure("urn:ietf:params:acme:error:caa :: forbidden", ["x.example.com"])
    assert msg.startswith("ACME_CAA:") and "x.example.com" in msg


def test_discard_removes_empty_certificate_dir(tmp_path):
    base = tmp_path / "7"
    vdir = base / "v1-abc"
    vdir.mkdir(parents=True)
    (vdir / "privkey.pem").write_text("k")
    cert_store.discard(str(vdir))
    assert not base.exists()


def test_discard_keeps_dir_with_other_versions(tmp_path):
    base = tmp_path / "8"
    (base / "v0-old").mkdir(parents=True)
    os.symlink("v0-old", str(base / "current"))
    vdir = base / "v1-new"
    vdir.mkdir()
    cert_store.discard(str(vdir))
    assert base.exists() and (base / "current").is_symlink()


def test_preflight_refuses_already_invalid_config():
    env = wc.Env(nginx_test_cmd=("sh", "-c", "echo 'unknown directive \\\"x\\\" in /etc/nginx/conf.d/zz.conf:1'; exit 1"))
    with pytest.raises(wc.WebconfError, match="CONFIG_ALREADY_INVALID") as exc:
        wc._preflight(env, "nginx")
    assert "zz.conf" in str(exc.value)


def test_preflight_accepts_valid_config():
    wc._preflight(wc.Env(nginx_test_cmd=("true",), apache_test_cmd=("true",)), "nginx")
    wc._preflight(wc.Env(nginx_test_cmd=("true",), apache_test_cmd=("true",)), "apache")


def test_audit_detail_is_single_line(monkeypatch, caplog):
    monkeypatch.setattr(cert_apply, "_execute", lambda *a, **k: {
        "order_id": 9, "success": False, "detail": "ligne 1\nligne 2\n  ligne 3"})
    with caplog.at_level(logging.INFO, logger="cybersafe.cert"):
        cert_apply.execute({"id": 9, "kind": "plan"}, journal=None, webconf=object())
    lines = [r.getMessage() for r in caplog.records if "en echec" in r.getMessage()]
    assert lines == ["[AUDIT] [cert] ordre 9 en echec : ligne 1 ligne 2 ligne 3"]
