"""Lecteur de fichiers Linux (SOC-304) : rotation sans perte ni doublon, lignes
en cours d'ecriture, fichier absent, volume demonte puis remonte, acces refuse."""
import os
import sys
import tempfile
import threading
import time

import pytest

pytestmark = pytest.mark.skipif(sys.platform.startswith("win"), reason="lecteur Linux")

from cybersafe_agent.platforms import linux as linux_mod  # noqa: E402
from cybersafe_agent.platforms.linux import LinuxLogTailer  # noqa: E402


class _Collect:
    def __init__(self):
        self.lines = []
        self.lock = threading.Lock()

    def __call__(self, line, path):
        with self.lock:
            self.lines.append(line)

    def wait_for(self, n, timeout=5.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self.lock:
                if len(self.lines) >= n:
                    return list(self.lines)
            time.sleep(0.02)
        with self.lock:
            return list(self.lines)


def _append(path, text):
    with open(path, "a", encoding="utf-8") as f:
        f.write(text)


@pytest.fixture
def tmpdir_path():
    with tempfile.TemporaryDirectory() as d:
        yield d


def _tailer(path, sink):
    t = LinuxLogTailer([path], sink, poll_interval=0.05)
    t.missing_retry = 0.1
    t.denied_retry = 0.1
    return t


def _started(t, settle=0.3):
    t.start()
    time.sleep(settle)
    return t


def test_starts_at_end_without_replaying_history(tmpdir_path):
    p = os.path.join(tmpdir_path, "access.log")
    _append(p, "old-1\nold-2\n")
    sink = _Collect()
    t = _started(_tailer(p, sink))
    try:
        _append(p, "new-1\n")
        assert sink.wait_for(1) == ["new-1"]
    finally:
        t.stop()


def test_rotation_by_rename_loses_and_duplicates_nothing(tmpdir_path):
    p = os.path.join(tmpdir_path, "access.log")
    _append(p, "")
    sink = _Collect()
    t = _tailer(p, sink)
    t.poll_interval = 0.4  # laisse le temps d'ecrire + tourner entre deux passages
    _started(t)
    try:
        _append(p, "a\n")
        assert sink.wait_for(1) == ["a"]
        # Entre deux passages du lecteur : fin de l'ancien fichier, rotation, debut du nouveau.
        _append(p, "b\nc\n")
        os.rename(p, os.path.join(tmpdir_path, "access-2026-11-30T20-00-00.000.log"))
        _append(p, "d\ne\n")
        got = sink.wait_for(5)
        time.sleep(0.6)
        assert sink.lines == ["a", "b", "c", "d", "e"]
        assert got == ["a", "b", "c", "d", "e"]
    finally:
        t.stop()


def test_rotation_with_late_creation_of_new_file(tmpdir_path):
    p = os.path.join(tmpdir_path, "access.log")
    _append(p, "")
    sink = _Collect()
    t = _started(_tailer(p, sink))
    try:
        _append(p, "x\n")
        os.rename(p, p + ".1")
        time.sleep(0.4)          # le nouveau fichier n'existe pas encore
        _append(p, "y\n")
        assert sink.wait_for(2) == ["x", "y"]
    finally:
        t.stop()


def test_partial_line_is_never_split(tmpdir_path):
    p = os.path.join(tmpdir_path, "access.log")
    _append(p, "")
    sink = _Collect()
    t = _started(_tailer(p, sink))
    try:
        _append(p, '{"logger":"http.log.access",')
        time.sleep(0.3)
        assert sink.lines == []
        _append(p, '"status":200}\n')
        assert sink.wait_for(1) == ['{"logger":"http.log.access","status":200}']
    finally:
        t.stop()


def test_missing_file_waits_then_follows(tmpdir_path):
    p = os.path.join(tmpdir_path, "logs", "access.log")
    sink = _Collect()
    t = _started(_tailer(p, sink))
    try:
        assert t._threads[0].is_alive()
        os.makedirs(os.path.dirname(p))
        _append(p, "")
        time.sleep(0.4)
        _append(p, "first\n")
        assert sink.wait_for(1) == ["first"]
    finally:
        t.stop()


def test_volume_unmounted_then_remounted_resumes_without_duplicates(tmpdir_path):
    """Meme inode qui disparait puis revient (demontage / remontage)."""
    p = os.path.join(tmpdir_path, "access.log")
    _append(p, "")
    sink = _Collect()
    t = _started(_tailer(p, sink))
    try:
        _append(p, "before\n")
        assert sink.wait_for(1) == ["before"]
        hidden = os.path.join(tmpdir_path, "hidden.log")
        os.rename(p, hidden)              # « volume demonte »
        time.sleep(0.4)
        os.rename(hidden, p)              # « remonte » : meme inode
        _append(p, "after\n")
        assert sink.wait_for(2) == ["before", "after"]
        time.sleep(0.3)
        assert sink.lines == ["before", "after"]
    finally:
        t.stop()


def test_truncation_reads_new_content(tmpdir_path):
    p = os.path.join(tmpdir_path, "access.log")
    _append(p, "")
    sink = _Collect()
    t = _started(_tailer(p, sink))
    try:
        _append(p, "one-long-line-before-truncation\n")
        assert sink.wait_for(1)
        with open(p, "w", encoding="utf-8") as f:
            f.write("z\n")
        assert sink.wait_for(2)[-1] == "z"
    finally:
        t.stop()


def test_permission_denied_is_retried_not_abandoned(tmpdir_path, monkeypatch):
    p = os.path.join(tmpdir_path, "access.log")
    _append(p, "")
    real_open = open
    state = {"denied": 3}

    def fake_open(path, *a, **k):
        if path == p and state["denied"] > 0:
            state["denied"] -= 1
            raise PermissionError(13, "Permission denied")
        return real_open(path, *a, **k)

    monkeypatch.setattr(linux_mod, "open", fake_open, raising=False)
    sink = _Collect()
    t = _started(_tailer(p, sink), settle=0.6)
    try:
        assert state["denied"] == 0
        _append(p, "ok\n")
        assert sink.wait_for(1) == ["ok"]
    finally:
        t.stop()


def test_callback_error_does_not_log_line_content(tmpdir_path, caplog):
    p = os.path.join(tmpdir_path, "access.log")
    _append(p, "")

    def boom(line, path):
        raise ValueError(line)

    t = _started(_tailer(p, boom))
    try:
        _append(p, "secret-token-abc\n")
        time.sleep(0.4)
        assert "secret-token-abc" not in caplog.text
    finally:
        t.stop()
