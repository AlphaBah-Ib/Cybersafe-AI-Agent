"""
Parser des journaux JSON de Caddy (SOC-304).

Deux types de source, meme format (une ligne = un objet JSON) :

  caddy_access : journal d'acces (logger "http.log.access" ou "http.log.access.*").
                 Normalise sur le schema nginx_access : ip, method, host, path,
                 status, size/bytes, duration_ms, user_agent, tls_version.
  caddy_error  : journaux d'execution de Caddy (tls.obtain, tls.renew, http, ...).
                 Sert surtout a voir un renouvellement de certificat qui echoue.

Securite (non negociable) :
  - Liste BLANCHE de champs : on ne recopie jamais l'objet Caddy. Des en-tetes,
    seuls User-Agent et Referer sont gardes ; Cookie, Authorization, Set-Cookie
    et resp_headers ne sont jamais lus.
  - Parametres d'URL sensibles (access_token, token, code, key, password, secret,
    email), sans tenir compte de la casse : valeur remplacee par REDACTED, dans
    l'URI comme dans le Referer. Les clients Bitwarden passent un access_token
    dans l'URL du canal de notifications (/notifications/hub?access_token=...).
  - Le champ "raw" envoye au backend est RECONSTRUIT a partir des champs deja
    nettoyes : la ligne Caddy brute ne quitte jamais le serveur.
  - Ligne invalide (JSON casse, tronquee, trop longue) : ignoree (None), comptee,
    jamais recopiee dans le journal local de l'agent.

Retour : un dict event (contrat /api/soc/ingest/) ou None si la ligne doit etre
ignoree (invalide, ou d'un autre logger que celui attendu).
"""
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import unquote_plus

from .nginx import _access_severity_and_type

logger = logging.getLogger("cybersafe.parser.caddy")

MAX_LINE_BYTES = 65536
REDACTED = "REDACTED"
SENSITIVE_PARAMS = frozenset({"access_token", "token", "code", "key", "password", "secret", "email"})

ACCESS_LOGGER = "http.log.access"
TLS_LOGGERS = ("tls.obtain", "tls.renew")

# version TLS (champ numerique de crypto/tls) -> libelle
_TLS_VERSIONS = {769: "TLSv1.0", 770: "TLSv1.1", 771: "TLSv1.2", 772: "TLSv1.3"}

_LEVEL_SEVERITY = {
    "debug": "info", "info": "info",
    "warn": "low", "warning": "low",
    "error": "medium",
    "dpanic": "high", "panic": "high", "fatal": "high",
}

# Compteurs (lisibles par les tests et le journal local). Aucun contenu de ligne.
STATS = {"invalid": 0, "other_logger": 0}
_LOG_EVERY = 1000

_FRACTION_RE = re.compile(r"\.(\d+)(?=[+-]\d{2}:?\d{2}$|$)")
_DURATION_RE = re.compile(r"^\s*([0-9]*\.?[0-9]+)\s*(ns|us|µs|ms|s|m|h)?\s*$")
_DURATION_UNIT = {"ns": 1e-6, "us": 1e-3, "µs": 1e-3, "ms": 1.0, "s": 1000.0, "m": 60000.0, "h": 3600000.0}


def reset_stats():
    for k in STATS:
        STATS[k] = 0


def _count_invalid():
    STATS["invalid"] += 1
    n = STATS["invalid"]
    if n == 1 or n % _LOG_EVERY == 0:
        logger.warning("[caddy] %d ligne(s) JSON invalide(s) ignoree(s) depuis le demarrage", n)


# ── Masquage des parametres d'URL ───────────────────────────────────────────
def redact_query(query: str) -> str:
    """Remplace la valeur des parametres sensibles par REDACTED (cle insensible a
    la casse, encodage de la cle tolere). L'ordre et les autres parametres sont
    conserves tels quels."""
    if not query:
        return query
    out = []
    for part in query.split("&"):
        if not part:
            out.append(part)
            continue
        name, sep, _value = part.partition("=")
        if not sep:  # parametre sans valeur : rien a masquer
            out.append(part)
            continue
        try:
            decoded = unquote_plus(name)
        except Exception:  # noqa: BLE001
            decoded = name
        if decoded.strip().lower() in SENSITIVE_PARAMS:
            out.append(f"{name}={REDACTED}")
        else:
            out.append(part)
    return "&".join(out)


def redact_uri(uri: str) -> str:
    """URI (chemin?requete#fragment) avec parametres sensibles masques.
    Le fragment, jamais envoye par un navigateur, est retire par prudence."""
    if not uri:
        return uri
    uri = uri.split("#", 1)[0]
    path, sep, query = uri.partition("?")
    if not sep:
        return path
    return f"{path}?{redact_query(query)}"


def redact_url(url: str) -> str:
    """Referer : URL complete, meme traitement sur sa partie requete."""
    if not url:
        return url
    url = url.split("#", 1)[0]
    base, sep, query = url.partition("?")
    if not sep:
        return base
    return f"{base}?{redact_query(query)}"


# ── Utilitaires ──────────────────────────────────────────────────────────────
def _load(line: str) -> Optional[dict]:
    if not line or len(line) > MAX_LINE_BYTES:
        return None
    try:
        obj = json.loads(line)
    except (ValueError, TypeError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _ts_iso(ts) -> Optional[str]:
    """ts Caddy : secondes depuis 1970 (defaut) ou chaine ISO 8601 (time_format)."""
    try:
        if isinstance(ts, bool):
            return None
        if isinstance(ts, (int, float)):
            return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
        if isinstance(ts, str) and ts:
            # Python 3.10 : fromisoformat n'accepte ni "Z" ni une fraction de
            # longueur quelconque -> normalisation a 6 chiffres.
            norm = _FRACTION_RE.sub(lambda m: "." + (m.group(1) + "000000")[:6],
                                    ts.strip().replace("Z", "+00:00"), count=1)
            dt = datetime.fromisoformat(norm)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return None
    return None


def _duration_ms(value) -> Optional[float]:
    """duration Caddy : secondes (defaut, float) ou chaine Go ("1.5ms")."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return round(float(value) * 1000.0, 3)
    if isinstance(value, str):
        m = _DURATION_RE.match(value)
        if m:
            return round(float(m.group(1)) * _DURATION_UNIT[m.group(2) or "s"], 3)
    return None


def _int(value, default=0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _header(headers, name: str) -> str:
    """Valeur d'un en-tete (Caddy : {"User-Agent": ["..."]}). Lu par nom exact,
    insensible a la casse ; aucun autre en-tete n'est parcouru en valeur."""
    if not isinstance(headers, dict):
        return ""
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == name.lower():
            if isinstance(value, list):
                value = value[0] if value else ""
            return str(value) if value is not None else ""
    return ""


def _str(value, limit: int) -> str:
    return str(value)[:limit] if isinstance(value, (str, int, float)) else ""


# ── caddy_access ─────────────────────────────────────────────────────────────
def parse_access(obj: dict) -> dict:
    """Champs normalises (liste blanche) d'un objet d'acces Caddy."""
    req = obj.get("request") if isinstance(obj.get("request"), dict) else {}
    headers = req.get("headers")
    ip = _str(req.get("client_ip") or req.get("remote_ip"), 64)
    parsed = {
        "ip": ip,
        "method": _str(req.get("method"), 16),
        "host": _str(req.get("host"), 253),
        "path": redact_uri(_str(req.get("uri"), 2000)),
        "status": _int(obj.get("status")),
        "size": _int(obj.get("size")),
        "user_agent": _str(_header(headers, "User-Agent"), 500),
    }
    parsed["bytes"] = parsed["size"]
    if req.get("proto"):
        parsed["protocol"] = _str(req.get("proto"), 16)
    duration = _duration_ms(obj.get("duration"))
    if duration is not None:
        parsed["duration_ms"] = duration
    referer = _header(headers, "Referer")
    if referer:
        parsed["referer"] = redact_url(referer[:500])
    tls = req.get("tls") if isinstance(req.get("tls"), dict) else None
    if tls:
        version = tls.get("version")
        if isinstance(version, int) and not isinstance(version, bool):
            parsed["tls_version"] = _TLS_VERSIONS.get(version, str(version))
        elif isinstance(version, str) and version:
            parsed["tls_version"] = version[:16]
        if tls.get("server_name"):
            parsed["tls_server_name"] = _str(tls.get("server_name"), 253)
    when = _ts_iso(obj.get("ts"))
    if when:
        parsed["caddy_time"] = when
    return parsed


def _access_raw(p: dict) -> str:
    """Ligne lisible reconstruite UNIQUEMENT depuis les champs nettoyes."""
    return (f'{p.get("ip") or "-"} "{p.get("method") or "-"} {p.get("host") or ""}{p.get("path") or ""}'
            f' {p.get("protocol") or "-"}" {p.get("status")} {p.get("size")}'
            f' {p.get("duration_ms", "-")}ms "{p.get("user_agent") or "-"}"')[:5000]


def line_to_event_access(line: str, source_path: str, fmt: str = "json") -> Optional[dict]:
    obj = _load(line)
    if obj is None:
        _count_invalid()
        return None
    name = obj.get("logger")
    if not (isinstance(name, str) and (name == ACCESS_LOGGER or name.startswith(ACCESS_LOGGER + "."))):
        STATS["other_logger"] += 1
        return None
    parsed = parse_access(obj)
    severity, event_type = _access_severity_and_type(parsed["status"])
    event_type = event_type.replace("nginx_", "caddy_", 1)
    return {
        "source": os.path.basename(source_path),
        "raw": _access_raw(parsed),
        "event_type": event_type,
        "severity": severity,
        "ts": parsed.get("caddy_time") or datetime.now(timezone.utc).isoformat(),
        "parsed": parsed,
    }


# ── caddy_error ──────────────────────────────────────────────────────────────
def parse_error(obj: dict) -> dict:
    level = _str(obj.get("level"), 16).lower() or "info"
    parsed = {
        "level": level,
        "logger": _str(obj.get("logger"), 100),
        "error_message": _str(obj.get("msg"), 1000),
    }
    if obj.get("error") is not None:
        parsed["error"] = _str(obj.get("error"), 2000)
    ident = obj.get("identifier")
    if isinstance(ident, str) and ident:
        parsed["identifiers"] = [ident[:253]]
    idents = obj.get("identifiers")
    if isinstance(idents, list):
        parsed["identifiers"] = [str(i)[:253] for i in idents[:20] if isinstance(i, str)]
    for key in ("issuer", "attempt", "retrying_in", "remaining"):
        if isinstance(obj.get(key), (str, int, float)) and not isinstance(obj.get(key), bool):
            parsed[key] = obj.get(key) if not isinstance(obj.get(key), str) else obj.get(key)[:200]
    when = _ts_iso(obj.get("ts"))
    if when:
        parsed["caddy_time"] = when
    return parsed


def line_to_event_error(line: str, source_path: str) -> Optional[dict]:
    obj = _load(line)
    if obj is None:
        _count_invalid()
        return None
    name = obj.get("logger")
    if isinstance(name, str) and (name == ACCESS_LOGGER or name.startswith(ACCESS_LOGGER + ".")):
        STATS["other_logger"] += 1  # journal d'acces : traite par caddy_access
        return None
    parsed = parse_error(obj)
    level = parsed["level"]
    severity = _LEVEL_SEVERITY.get(level, "medium")
    if parsed["logger"].startswith(TLS_LOGGERS) and level in ("error", "dpanic", "panic", "fatal"):
        event_type, severity = "caddy_tls_renewal_failed", "high"
    else:
        event_type = f"caddy_{re.sub(r'[^a-z]', '', level) or 'log'}"
    raw = f'{level} {parsed["logger"] or "-"} {parsed["error_message"]}'
    if parsed.get("identifiers"):
        raw += " [" + ",".join(parsed["identifiers"]) + "]"
    if parsed.get("error"):
        raw += f' error="{parsed["error"]}"'
    return {
        "source": os.path.basename(source_path),
        "raw": raw[:5000],
        "event_type": event_type,
        "severity": severity,
        "ts": parsed.get("caddy_time") or datetime.now(timezone.utc).isoformat(),
        "parsed": parsed,
    }


__all__ = ["redact_query", "redact_uri", "redact_url", "parse_access", "parse_error",
           "line_to_event_access", "line_to_event_error", "STATS", "reset_stats"]
