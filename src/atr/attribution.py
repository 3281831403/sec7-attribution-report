"""Attribution Reporting: source registration, matching and attribution.

One attribution runs four ordered stages: the source and the trigger are
parsed, the source is registered against the per-origin registries, live
sources are ranked for a trigger, and the winning source is attributed, which
burns the trigger's deduplication key.  A refusal never mutates the state.
"""

from __future__ import annotations

MAX_ACTIVE = 20
MAX_PRIORITY = 100
SOURCE_ID_LEN = 16
PARAM_NAMES = ("exp", "pri", "dd")
STATUSES = ("active", "attributed", "expired")
DEDUP_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_-")
_HEX = "0123456789abcdef"


def _norm_origin(value):
    if not isinstance(value, str):
        raise ValueError("invalid source")
    scheme, sep, rest = value.strip().partition("://")
    if not sep or scheme.lower() != "https" or not rest:
        raise ValueError("invalid source")
    if "?" in rest or "#" in rest:
        raise ValueError("invalid source")
    authority = rest.split("/", 1)[0]
    if "@" in authority:
        raise ValueError("invalid source")
    host, colon, port = authority.partition(":")
    host = host.rstrip(".").lower()
    if not host or any(not label or len(label) > 63 for label in host.split(".")):
        raise ValueError("invalid source")
    if not colon:
        return "https://" + host
    if not (port.isascii() and port.isdigit()):
        raise ValueError("invalid source")
    number = int(port)
    if not 0 < number < 65536:
        raise ValueError("invalid source")
    if number == 443:
        return "https://" + host
    return "https://" + host + ":" + str(number)


def _check_id(value, what):
    text = str(value).strip()
    if len(text) != SOURCE_ID_LEN or any(ch not in _HEX for ch in text.lower()):
        raise ValueError("invalid " + what)
    return text.lower()


def _check_dedup(value):
    text = str(value).strip()
    if not 1 <= len(text) <= 16 or any(ch not in DEDUP_CHARS for ch in text.lower()):
        raise ValueError("invalid dedup")
    return text.lower()


def parse_source(raw):
    """Parse ``<origin>|<source-id>|exp=<s>|pri=<0..100>|dd=<key>``."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid source")
    parts = raw.split("|")
    if len(parts) < 2:
        raise ValueError("invalid source")
    origin = _norm_origin(parts[0])
    source_id = _check_id(parts[1], "source")
    seen = {}
    warnings = []
    for part in parts[2:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field:
            raise ValueError("invalid source")
        if field not in PARAM_NAMES:
            warnings.append("unknown:" + field)
            continue
        if field in seen:
            warnings.append("duplicate:" + field)
            continue
        seen[field] = value.strip()
    if "exp" not in seen:
        raise ValueError("invalid source")
    expires = seen["exp"]
    if not (expires.isascii() and expires.isdigit()):
        raise ValueError("invalid source")
    priority = 1
    if "pri" in seen:
        text = seen["pri"]
        if text.isascii() and text.isdigit() and 0 <= int(text) <= MAX_PRIORITY:
            priority = int(text)
        else:
            warnings.append("priority-invalid")
    dedup = ""
    if "dd" in seen:
        try:
            dedup = _check_dedup(seen["dd"])
        except ValueError:
            warnings.append("dedup-invalid")
    return {
        "origin": origin,
        "source_id": source_id,
        "expires_at": int(expires),
        "priority": priority,
        "dedup": dedup,
        "warnings": sorted(set(warnings)),
    }


def parse_trigger(raw):
    """Parse ``<origin>|<trigger-id>|dd=<key>``; the dedup key is mandatory."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid trigger")
    parts = raw.split("|")
    if len(parts) < 2:
        raise ValueError("invalid trigger")
    origin = _norm_origin(parts[0])
    trigger_id = _check_id(parts[1], "trigger")
    seen = {}
    warnings = []
    for part in parts[2:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field or field != "dd":
            raise ValueError("invalid trigger")
        if field in seen:
            warnings.append("duplicate:" + field)
            continue
        seen[field] = value.strip()
    if "dd" not in seen:
        raise ValueError("invalid trigger")
    return {
        "origin": origin,
        "trigger_id": trigger_id,
        "dedup": _check_dedup(seen["dd"]),
        "warnings": sorted(set(warnings)),
    }


def _is_stale(deadline, now):
    return now > deadline


def _check_state(state):
    if not isinstance(state, dict):
        raise ValueError("invalid state")
    for field in ("sources", "dedup"):
        if not isinstance(state.get(field), dict):
            raise ValueError("invalid state")
    if not isinstance(state.get("reports"), list):
        raise ValueError("invalid state")
    for source in state["sources"].values():
        if not isinstance(source, dict) or source.get("status") not in STATUSES:
            raise ValueError("invalid state")


def _copy(state):
    return {
        "sources": {key: dict(value) for key, value in state["sources"].items()},
        "dedup": {key: list(value) for key, value in state["dedup"].items()},
        "reports": [dict(row) for row in state["reports"]],
    }


def register(state, source, now):
    """Register one source; a refused registration leaves the state alone."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    parsed = parse_source(source) if isinstance(source, str) else dict(source)
    if parsed["source_id"] in state["sources"]:
        return {"state": _copy(state), "codes": ["duplicate-source"], "source": parsed["source_id"]}
    if _is_stale(parsed["expires_at"], now):
        return {"state": _copy(state), "codes": ["source-expired"], "source": parsed["source_id"]}
    active = sum(1 for row in state["sources"].values() if row["status"] == "active")
    if active >= MAX_ACTIVE:
        return {"state": _copy(state), "codes": ["registry-full"], "source": parsed["source_id"]}
    new = _copy(state)
    new["sources"][parsed["source_id"]] = {
        "origin": parsed["origin"],
        "expires_at": parsed["expires_at"],
        "priority": parsed["priority"],
        "dedup": parsed["dedup"],
        "status": "active",
        "registered_at": now,
    }
    return {"state": new, "codes": [], "source": parsed["source_id"]}


def _rank(row):
    source, source_id = row
    return (-source["priority"], source["registered_at"], source_id)


def match(state, trigger, now):
    """Return the live source ids for one trigger, best candidate first."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    parsed = parse_trigger(trigger) if isinstance(trigger, str) else dict(trigger)
    burned = set(state["dedup"].get(parsed["origin"], ()))
    found = []
    for source_id in state["sources"]:
        source = state["sources"][source_id]
        if source["status"] != "active" or source["origin"] != parsed["origin"]:
            continue
        if _is_stale(source["expires_at"], now):
            continue
        if source["dedup"] and source["dedup"] in burned:
            continue
        found.append((source, source_id))
    found.sort(key=_rank)
    return [source_id for _, source_id in found]


def attribute(state, trigger, now):
    """Attribute one trigger to the best-live source and burn its dedup key."""
    _check_state(state)
    parsed = parse_trigger(trigger) if isinstance(trigger, str) else dict(trigger)
    candidates = match(state, trigger, now)
    if not candidates:
        return {"state": _copy(state), "codes": ["no-match"], "report": None}
    winner = candidates[0]
    new = _copy(state)
    new["sources"][winner]["status"] = "attributed"
    used = new["dedup"].setdefault(parsed["origin"], [])
    if parsed["dedup"] not in used:
        used.append(parsed["dedup"])
        used.sort()
    report = {
        "source": winner,
        "trigger": parsed["trigger_id"],
        "priority": new["sources"][winner]["priority"],
        "dedup": parsed["dedup"],
    }
    new["reports"].append(dict(report))
    return {"state": new, "codes": [], "report": report}


def expire(state, now):
    """Mark stale active sources as expired; repeats change nothing."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    new = _copy(state)
    expired = []
    for source_id in sorted(new["sources"]):
        source = new["sources"][source_id]
        if source["status"] == "active" and _is_stale(source["expires_at"], now):
            source["status"] = "expired"
            expired.append(source_id)
    return {"state": new, "expired": tuple(expired)}


def summary(state):
    """Count sources by status, reports and per-origin registrations."""
    _check_state(state)
    counts = {name: 0 for name in STATUSES}
    origins = {}
    for source in state["sources"].values():
        counts[source["status"]] += 1
        origins[source["origin"]] = origins.get(source["origin"], 0) + 1
    return {
        "sources": counts,
        "reports": len(state["reports"]),
        "origins": {key: origins[key] for key in sorted(origins)},
        "dedup": {key: list(state["dedup"][key]) for key in sorted(state["dedup"])},
    }