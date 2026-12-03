# -*- coding: utf-8 -*-
"""
[CERT04] Corrections de recette : ecriture a travers les liens symboliques
(sites-enabled -> sites-available) et journal d'audit de chaque ordre.
    python3 -m pytest tests/test_cert_symlink_audit.py -v
"""
import logging
import os

import pytest

from cybersafe_agent import cert_apply, cert_webconf as wc


@pytest.fixture
def layout(tmp_path):
    avail = tmp_path / "sites-available"
    enabled = tmp_path / "sites-enabled"
    avail.mkdir(mode=0o755)
    enabled.mkdir(mode=0o755)
    os.chmod(avail, 0o755)
    target = avail / "site"
    target.write_text("server { listen 80; }\n")
    link = enabled / "site"
    link.symlink_to(target)
    return link, target


def test_write_through_symlink_keeps_link(layout):
    link, target = layout
    wc._atomic_write(str(link), "server { listen 443 ssl; }\n", os.stat(str(link)))
    assert os.path.islink(str(link))
    assert target.read_text() == "server { listen 443 ssl; }\n"
    assert link.read_text() == "server { listen 443 ssl; }\n"
    assert not any(p.name.endswith(".cybersafe-tmp") for p in target.parent.iterdir())


def test_regular_file_unchanged_behaviour(tmp_path):
    f = tmp_path / "plain.conf"
    f.write_text("a\n")
    wc._atomic_write(str(f), "b\n", os.stat(str(f)))
    assert f.read_text() == "b\n" and not os.path.islink(str(f))


def test_restore_goes_through_symlink(layout, tmp_path):
    link, target = layout
    backup = tmp_path / "bak"
    backup.write_text("server { listen 80; }\n")
    target.write_text("modifie\n")
    wc._restore_from({"files": {str(link): {"existed": True, "backup": str(backup)}}})
    assert os.path.islink(str(link))
    assert target.read_text() == "server { listen 80; }\n"


def test_dangling_symlink_refused(tmp_path):
    link = tmp_path / "dangling"
    link.symlink_to(tmp_path / "absent")
    with pytest.raises(wc.WebconfError, match="SYMLINK_UNSAFE"):
        wc._atomic_write(str(link), "x\n")
    assert os.path.islink(str(link)) and not (tmp_path / "absent").exists()


def test_symlink_to_directory_refused(tmp_path):
    d = tmp_path / "dir"
    d.mkdir()
    link = tmp_path / "link"
    link.symlink_to(d)
    with pytest.raises(wc.WebconfError, match="SYMLINK_UNSAFE"):
        wc._atomic_write(str(link), "x\n")


def test_world_writable_target_dir_refused(layout):
    link, target = layout
    os.chmod(str(target.parent), 0o777)
    try:
        with pytest.raises(wc.WebconfError, match="SYMLINK_UNSAFE"):
            wc._atomic_write(str(link), "x\n")
        assert target.read_text() == "server { listen 80; }\n"
    finally:
        os.chmod(str(target.parent), 0o755)


def test_execute_audits_success_without_pem(monkeypatch, caplog):
    monkeypatch.setattr(cert_apply, "_execute", lambda *a, **k: {
        "order_id": 7, "success": True, "detail": "Certificat emis, installe et verifie en HTTPS.",
        "plan_sha256": "ab" * 32, "certificate_pem": "-----BEGIN CERTIFICATE-----XYZ",
        "chain_pem": "-----BEGIN CERTIFICATE-----XYZ"})
    order = {"id": 7, "kind": "issue_install", "certificate_id": 1,
             "web_server": "nginx", "hostnames": ["certtest.example.com"]}
    with caplog.at_level(logging.INFO, logger="cybersafe.cert"):
        res = cert_apply.execute(order, journal=None, webconf=object())
    assert res["success"]
    text = caplog.text
    assert "ordre 7 recu" in text and "certtest.example.com" in text
    assert "ordre 7 termine" in text
    assert "BEGIN" not in text


def test_execute_audits_failure(monkeypatch, caplog):
    monkeypatch.setattr(cert_apply, "_execute", lambda *a, **k: {
        "order_id": 8, "success": False, "detail": "test de configuration Nginx en echec"})
    with caplog.at_level(logging.INFO, logger="cybersafe.cert"):
        cert_apply.execute({"id": 8, "kind": "plan"}, journal=None, webconf=object())
    assert "ordre 8 en echec : test de configuration Nginx en echec" in caplog.text
