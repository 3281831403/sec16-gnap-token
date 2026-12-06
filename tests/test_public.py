"""Public acceptance tests for GNAP grant requests."""

from __future__ import annotations

import hashlib

import pytest

from gnaptok import (
    STAGES,
    check_request,
    check_rights,
    check_subject,
    compile_server,
    mint_token,
    profile,
    respond,
    run_gnap,
)

X256 = "a" * 43
Y256 = "b" * 43


def doc(**over):
    raw = {
        "key_id": "key-abcd",
        "types": ["orders", "profile"],
        "token_ttl": 300,
        "require_subject": False,
        "modes": ["redirect", "user_code"],
    }
    raw.update(over)
    return {"server": raw}


def right(**over):
    raw = {"type": "orders", "actions": ["read", "list"], "locations": ["https://api.example"]}
    raw.update(over)
    return raw


def body(**over):
    raw = {
        "access_token": {"access": [right()]},
        "client": {"key": {"proof": "httpsig", "jwk": {"kty": "EC", "crv": "P-256", "x": X256, "y": Y256}}},
        "subject": {"sub_ids": [{"format": "email", "email": "user@example.com"}]},
        "interaction": {"start": ["redirect"]},
    }
    raw.update(over)
    return raw


def flow(server_over=None, request_body=None):
    server = compile_server(doc(**(server_over or {})))
    payload = request_body if request_body is not None else body()
    return respond(
        mint_token(check_subject(check_rights(check_request(server, payload), payload)))
    )


def test_token_lifetime_follows_policy():
    assert flow()["expires_in"] == 300
    assert flow({"token_ttl": 600})["expires_in"] == 600


def test_interaction_modes_are_all_checked():
    payload = body(interaction={"start": ["redirect", "user_code"]})
    server = compile_server(doc(modes=["redirect"]))
    state = check_subject(check_rights(check_request(server, payload), payload))
    assert state["state"] == "skipped" and state["reason"] == "interaction"


def test_rights_accept_every_configured_type():
    state = check_rights(
        check_request(compile_server(doc()), body(access_token={"access": [right(type="profile")]})),
        body(access_token={"access": [right(type="profile")]}),
    )
    assert state["state"] == "checked"
    assert state["rights"][0]["type"] == "profile"


def test_token_is_bound_to_the_instance_key():
    one = flow()
    other = flow(
        request_body=body(
            client={"key": {"proof": "httpsig", "jwk": {"kty": "EC", "crv": "P-256", "x": "c" * 43, "y": "d" * 43}}}
        )
    )
    assert one["access_token"].startswith("gnap_at_")
    assert len(one["access_token"]) == 40
    assert one["access_token"] != other["access_token"]


def test_response_shape_is_exact():
    state = flow()
    assert state["state"] == "granted" and state["stages"] == list(STAGES)
    assert state["token_type"] == "gnap"
    assert state["manage"].startswith("https://as.example/manage/")
    assert set(state) == {
        "state",
        "stage",
        "stages",
        "access_token",
        "token_type",
        "expires_in",
        "access",
        "manage",
    }