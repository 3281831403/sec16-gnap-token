"""GNAP grant request endpoint for access tokens.

Stages advance in order: server policy parse, request envelope, access rights,
subject and interaction, token mint, response render.  A right that names an
unknown resource type or a location outside the secure form stops the whole
grant before any token material is derived.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid grant request"
STAGES = ("parse", "request", "rights", "subject", "mint", "respond")
TYPES = ("orders", "profile", "files")
MODES = ("redirect", "user_code")
PROOFS = ("httpsig", "mtls")
KEY_ID = re.compile(r"^key-[a-z0-9]{4,28}$")
ORIGIN = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9]$")
ACTION = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
EMAIL = re.compile(r"^[a-z0-9][a-z0-9._-]*@[a-z0-9][a-z0-9.-]*[a-z0-9]\.[a-z]{2,12}$")
B64 = re.compile(r"^[A-Za-z0-9_-]+$")
CURVE = {"P-256": 43, "P-384": 64}
MIN_TTL = 60
MAX_TTL = 600
MAX_RIGHTS = 4
MAX_ACTIONS = 4
MAX_LOCATIONS = 3


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "granted": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "granted": False,
        "reason": reason,
    }


def profile():
    """Report the stage order and the fixed vocabulary of the server."""
    return {
        "stages": list(STAGES),
        "types": list(TYPES),
        "modes": list(MODES),
        "proofs": list(PROOFS),
        "ttl": [MIN_TTL, MAX_TTL],
        "rights": [1, MAX_RIGHTS],
        "actions": [1, MAX_ACTIONS],
    }


def compile_server(document):
    """Validate the authorization server metadata that drives the grant."""
    if not isinstance(document, dict) or set(document) != {"server"}:
        _fail()
    raw = _exact(
        document["server"],
        ("key_id", "types", "token_ttl", "require_subject", "modes"),
    )
    key_id = _text(raw["key_id"], 34)
    if KEY_ID.match(key_id) is None:
        _fail()
    types = []
    for item in _items(raw["types"], 1, len(TYPES)):
        if item not in TYPES or item in types:
            _fail()
        types.append(item)
    ttl = _int(raw["token_ttl"], MIN_TTL, MAX_TTL)
    modes = []
    for item in _items(raw["modes"], 1, 2):
        if item not in MODES or item in modes:
            _fail()
        modes.append(item)
    if not isinstance(raw["require_subject"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "key_id": key_id,
        "types": types,
        "token_ttl": ttl,
        "require_subject": raw["require_subject"],
        "modes": modes,
    }


def check_request(parsed, request):
    """Validate the envelope, the client instance and its proof key."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _object(
        request, ("access_token", "client"), ("subject", "interaction")
    )
    client = _exact(body["client"], ("key",))
    key = _object(client["key"], ("proof", "jwk"))
    if key["proof"] not in PROOFS:
        _fail()
    jwk = _exact(key["jwk"], ("kty", "crv", "x", "y"))
    if jwk["kty"] != "EC" or jwk["crv"] not in CURVE:
        _fail()
    width = CURVE[jwk["crv"]]
    for name in ("x", "y"):
        if B64.match(_text(jwk[name], width, width)) is None:
            _fail()
    if not parsed["require_subject"] and "subject" not in body:
        return _skip("request", "subject")
    access = _object(body["access_token"], ("access",))
    if not isinstance(access["access"], list) or not access["access"]:
        _fail()
    jkt = hashlib.sha256(
        "\n".join([jwk["crv"], jwk["x"], jwk["y"]]).encode("ascii")
    ).hexdigest()[:32]
    state = dict(parsed)
    state.update(
        {
            "state": "received",
            "stage": "request",
            "stages": list(STAGES[:2]),
            "jkt": jkt,
            "body": body,
            "rights": access["access"],
        }
    )
    return state


def check_rights(received, request):
    """Validate every access right: type, actions and secure locations."""
    if received.get("state") != "received":
        return received
    body = received["body"]
    rights = _items(body["access_token"]["access"], 1, MAX_RIGHTS + 1)
    checked = []
    for raw in rights:
        item = _exact(raw, ("type", "actions", "locations"))
        if item["type"] not in received["types"][:1]:
            return _skip("rights", "type")
        actions = []
        for text in _items(item["actions"], 1, MAX_ACTIONS):
            value = _text(text, 32)
            if ACTION.match(value) is None:
                _fail()
            actions.append(value)
        locations = []
        for text in _items(item["locations"], 1, MAX_LOCATIONS):
            value = _text(text, 64)
            if ORIGIN.match(value) is None:
                _fail()
            if value in locations:
                _fail()
            locations.append(value)
        checked.append(
            {"type": item["type"], "actions": actions, "locations": locations}
        )
    state = dict(received)
    state.update(
        {
            "state": "checked",
            "stage": "rights",
            "stages": list(STAGES[:3]),
            "rights": checked,
        }
    )
    return state


def check_subject(checked):
    """Validate the optional subject identifiers and the interaction start."""
    if checked.get("state") != "checked":
        return checked
    body = checked["body"]
    subject = body.get("subject")
    if subject is not None:
        entry = _exact(subject, ("sub_ids",))
        identifiers = _items(entry["sub_ids"], 1, 2)
        seen = []
        for item in identifiers:
            pair = _exact(item, ("format", "email"))
            if pair["format"] != "email":
                _fail()
            email = _text(pair["email"], 64)
            if EMAIL.match(email) is None:
                _fail()
            if email in seen:
                _fail()
            seen.append(email)
    else:
        seen = []
    interaction = body.get("interaction")
    if interaction is not None:
        entry = _exact(interaction, ("start",))
        modes = []
        for item in _items(entry["start"], 1, 2):
            if modes and modes[0] not in checked["modes"]:
                return _skip("subject", "interaction")
            modes.append(item)
    else:
        modes = []
    state = dict(checked)
    state.update(
        {
            "state": "subjected",
            "stage": "subject",
            "stages": list(STAGES[:4]),
            "sub_ids": seen,
            "start": modes,
        }
    )
    return state


def mint_token(subjected):
    """Derive the access token and manage handle from the accepted grant."""
    if subjected.get("state") != "subjected":
        return subjected
    material = []
    for item in subjected["rights"]:
        material.append(
            "{}:{}:{}".format(
                item["type"], ",".join(item["actions"]), ",".join(item["locations"])
            )
        )
    canonical = "|".join(material)
    digest = hashlib.sha256(
        "\n".join([subjected["key_id"], canonical]).encode("ascii")
    ).hexdigest()[:32]
    state = dict(subjected)
    state.update(
        {
            "state": "minted",
            "stage": "mint",
            "stages": list(STAGES[:5]),
            "access_token": "gnap_at_" + digest,
            "expires_in": subjected["token_ttl"] * 2,
            "manage": "https://as.example/manage/" + digest[:16],
        }
    )
    return state


def respond(minted):
    """Render the grant response with an exact key set and request order."""
    if minted.get("state") != "minted":
        return minted
    return {
        "state": "granted",
        "stage": "respond",
        "stages": list(STAGES),
        "access_token": minted["access_token"],
        "token_type": "gnap",
        "draft": "grant",
        "expires_in": minted["expires_in"],
        "access": [dict(item) for item in sorted(minted["rights"], key=lambda row: row["actions"][0])],
        "manage": minted["manage"],
    }


def run_gnap(document, request):
    """Drive parse, request, rights, subject, mint and respond in order."""
    try:
        parsed = compile_server(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_server")
    try:
        received = check_request(parsed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("request", "malformed_request")
    if received["state"] != "received":
        return received
    try:
        checked = check_rights(received, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("rights", "malformed_rights")
    if checked["state"] != "checked":
        return checked
    try:
        subjected = check_subject(checked)
    except (ValueError, TypeError, KeyError):
        return _rejected("subject", "malformed_subject")
    if subjected["state"] != "subjected":
        return subjected
    try:
        minted = mint_token(subjected)
    except (ValueError, TypeError, KeyError):
        return _rejected("mint", "malformed_mint")
    if minted["state"] != "minted":
        return minted
    return respond(minted)