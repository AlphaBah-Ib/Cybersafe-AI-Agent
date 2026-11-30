"""
Tail multi-fichiers pour Linux (et macOS, par extension).

SOC-200 / Phase 2 :
Anciennement situé dans cybersafe_agent/tailer.py, ce code a été déplacé
ici dans le cadre du refactor multi-plateforme. La façade publique reste
cybersafe_agent.tailer.LogTailer (alias vers LinuxLogTailer sur Linux,
WindowsLogTailer sur Windows).

Spécificités Linux/macOS :
- Tail en continu (suivi de la fin du fichier, comme `tail -f`)
- 1 thread par fichier surveillé
- Détecte la rotation de logs (logrotate) via comparaison d'inode
- Détecte la troncature et ré-ouvre le fichier

Note : utilise `os.fstat().st_ino` qui n'existe que sur Linux/macOS.
Pour Windows, voir cybersafe_agent.platforms.windows.WindowsLogTailer.
"""
import logging
import os
import threading
from typing import Callable, List


logger = logging.getLogger("cybersafe.tailer.linux")


class LinuxLogTailer:
    """
    Surveille plusieurs fichiers de log Linux et appelle un callback
    pour chaque nouvelle ligne détectée.

    Args:
        paths: Liste de chemins absolus à surveiller
            (ex: ["/var/log/auth.log", "/var/log/syslog"])
        callback: Fonction(line, source_path) appelée pour chaque ligne
        poll_interval: Intervalle entre 2 polls (secondes)
    """

    def __init__(
        self,
        paths: List[str],
        callback: Callable[[str, str], None],
        poll_interval: float = 1.0,
    ):
        self.paths = paths
        self.callback = callback
        self.poll_interval = poll_interval

        self._stop_event = threading.Event()
        self._threads: List[threading.Thread] = []

    def start(self):
        """Démarre un thread par fichier (idempotent)."""
        if self._threads:
            logger.warning("LinuxLogTailer.start() called twice; ignoring second call")
            return
        if not self.paths:
            logger.warning("No source files configured - tailer is idle")
            return
        for path in self.paths:
            t = threading.Thread(
                target=self._tail_loop,
                args=(path,),
                daemon=True,
                name=f"tailer-{os.path.basename(path)}",
            )
            t.start()
            self._threads.append(t)

    def stop(self):
        """Arrête proprement tous les threads."""
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=3.0)

    # Delais de nouvelle tentative (surcharges dans les tests).
    missing_retry = 5.0   # fichier absent (pas encore cree, volume demonte)
    denied_retry = 30.0   # acces refuse (volume verrouille, ACL pas encore posee)
    max_pending = 1024 * 1024  # ligne sans fin au-dela : emise telle quelle

    def _emit(self, data: bytes, path: str):
        line = data.decode("utf-8", errors="replace").rstrip("\r\n")
        if not line:
            return
        try:
            self.callback(line, path)
        except Exception as e:  # noqa: BLE001 — jamais le contenu de la ligne
            logger.error(f"Error in callback for {path}: {type(e).__name__}")

    @staticmethod
    def _rotation(path: str, inode: int, f) -> "str | None":
        """None si rien n'a change, sinon 'rotated' | 'truncated' | 'vanished'."""
        try:
            st = os.stat(path)
        except (FileNotFoundError, PermissionError, NotADirectoryError):
            return "vanished"
        if st.st_ino != inode:
            return "rotated"
        if f.tell() > os.fstat(f.fileno()).st_size:
            return "truncated"
        return None

    def _tail_loop(self, path: str):
        """Boucle de tail pour un fichier (1 thread par fichier).

        Garanties (SOC-304) :
          - premiere ouverture : fin du fichier (pas de rejeu de l'historique) ;
          - rotation (renommage + nouveau fichier, ex. Caddy roll_size, logrotate
            create) : l'ancien fichier est lu jusqu'au bout, puis le nouveau depuis
            son debut -> aucune ligne perdue ni dupliquee ;
          - fichier qui disparait puis revient avec le MEME inode (volume demonte
            puis remonte) : reprise a la position deja lue ;
          - ligne en cours d'ecriture (sans fin de ligne) : attendue, jamais
            transmise coupee ;
          - fichier absent ou acces refuse : nouvelle tentative, sans abandon.
        """
        logger.info(f"  [WATCH] {path}")
        last_inode, last_offset = None, 0
        expect_new = False   # le prochain fichier inconnu est neuf : le lire depuis le debut
        warned = None

        while not self._stop_event.is_set():
            try:
                f = open(path, "rb")
            except FileNotFoundError:
                if warned != "missing":
                    logger.warning(f"  [WARN] File not found: {path} (waiting...)")
                    warned = "missing"
                self._stop_event.wait(self.missing_retry)
                continue
            except PermissionError:
                if warned != "denied":
                    logger.error(f"  [ERROR] Permission denied: {path} "
                                 f"(nouvel essai toutes les {int(self.denied_retry)} s)")
                    warned = "denied"
                self._stop_event.wait(self.denied_retry)
                continue
            except Exception as e:  # noqa: BLE001
                logger.error(f"  [ERROR] Unexpected error on {path}: {type(e).__name__}")
                self._stop_event.wait(self.missing_retry)
                continue

            if warned:
                logger.info(f"  [WATCH] {path} accessible, lecture reprise")
                warned = None
            with f:
                inode = os.fstat(f.fileno()).st_ino
                size = os.fstat(f.fileno()).st_size
                if inode == last_inode and size >= last_offset:
                    f.seek(last_offset)
                elif expect_new:
                    f.seek(0)
                else:
                    f.seek(0, os.SEEK_END)
                last_inode, last_offset, expect_new = inode, f.tell(), False
                pending = b""

                while not self._stop_event.is_set():
                    chunk = f.readline()
                    if chunk:
                        if not chunk.endswith(b"\n"):
                            pending += chunk
                            if len(pending) > self.max_pending:
                                self._emit(pending, path)
                                pending = b""
                                last_offset = f.tell()
                            continue
                        self._emit(pending + chunk, path)
                        pending = b""
                        last_offset = f.tell()
                        continue

                    self._stop_event.wait(self.poll_interval)
                    reason = self._rotation(path, inode, f)
                    if reason is None:
                        continue
                    if reason == "truncated":
                        logger.info(f"  [ROTATE] {path} truncated (re-opening)")
                        last_offset = 0
                        break
                    # Ancien fichier (renomme ou supprime) : lu jusqu'au bout.
                    for rest in f.readlines():
                        data = pending + rest
                        pending = b""
                        if data.endswith(b"\n"):
                            self._emit(data, path)
                        else:
                            pending = data
                    if pending:  # derniere ligne jamais terminee : transmise (le parser tranche)
                        self._emit(pending, path)
                        pending = b""
                    last_offset = f.tell()
                    if reason == "rotated":
                        logger.info(f"  [ROTATE] {path} (re-opening)")
                    else:
                        logger.warning(f"  [WARN] File disappeared: {path}")
                    expect_new = True
                    break
