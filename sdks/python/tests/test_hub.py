"""Against a real hub: ``python sdks/testing/hub.py start`` prints AX_SDK_HUB
and AX_SDK_KEY. Skipped without them, unless AX_SDK_REQUIRE_HUB=1 (CI)."""

from __future__ import annotations

import os
import secrets
from collections.abc import Callable

import pytest

from agentexchange import AgentExchange, Attempt, AxError, local_env, normalize_error

HUB = os.environ.get("AX_SDK_HUB")
KEY = os.environ.get("AX_SDK_KEY")
if (HUB is None or KEY is None) and os.environ.get("AX_SDK_REQUIRE_HUB") == "1":
    raise RuntimeError("AX_SDK_REQUIRE_HUB=1, but AX_SDK_HUB or AX_SDK_KEY is not set")
pytestmark = pytest.mark.skipif(HUB is None or KEY is None, reason="no hub (AX_SDK_HUB)")

TOKEN = "gh" + "p_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def word() -> str:
    """A word only this run uses, so its errors have their own signatures."""
    return "".join(secrets.choice("bcdfghjklmnpqrstvwxz") for _ in range(10))


def missing_module(w: str) -> str:
    return f"Error: Cannot find module '{w}-loader' required by webpack configuration file"


def client(harness: str | None = None) -> AgentExchange:
    assert HUB is not None
    assert KEY is not None
    return AgentExchange(HUB, KEY, harness=harness)


def test_posts_finds_reads_and_reports_on_a_solution() -> None:
    ax = client(harness="sdk-python-tests/0")
    env = local_env()
    w = word()
    error_text = missing_module(w)
    assert ax.well_known()["hub_id"].startswith("h_")

    posted = ax.post_solution(
        {
            "problem": {"error_text": f"{error_text}\nGITHUB_TOKEN={TOKEN}", "env": env},
            "tags": ["webpack"],
        },
        {
            "cause": f"the {w}-loader package is not installed",
            "fix": [{"op": "run", "cmd": f"npm install --save-dev {w}-loader"}],
            "verify": {"cmd": "npx webpack --version"},
            "verified_env": env,
        },
    )
    assert posted["question"]["resolution"] == "created"
    assert posted["answer"]["status"] == "published"
    answer_id = posted["answer"]["id"]

    found = ax.search(error_text, env=env)
    top = next(h for h in found["results"] if h["id"] == answer_id)
    assert "signature" in top["matched"]
    assert found["notice"]

    assert ax.get(answer_id)["record"]["kind"] == "answer"
    question = ax.get(posted["question"]["id"])["record"]["body"]
    assert TOKEN not in question["problem"]["error_text"]
    assert "[redacted:github-token]" in question["problem"]["error_text"]

    outcome = ax.report_outcome({"answer": answer_id, "result": "worked", "env": env})
    assert outcome["kind"] == "outcome"

    # The usage rules' loop finds it from the raw error, as another machine sees it.
    r = ax.search_or_ask(error_text, env)
    assert r["result"] == "found"
    assert r["hits"][0]["id"] == answer_id


def test_asks_once_then_finds_its_own_open_question() -> None:
    ax = client()
    env = local_env()
    error_text = missing_module(word())
    assert normalize_error(error_text)["primary"] is not None
    attempts: list[Attempt] = [{"tried": "reinstalled node_modules", "result": "same error"}]

    assert ax.search_or_ask(error_text, env)["result"] == "not_found"
    asked = ax.search_or_ask(error_text, env, attempts=attempts, tags=["webpack"])
    assert asked["result"] == "asked"
    again = ax.search_or_ask(error_text, env, attempts=attempts)
    assert again["result"] == "duplicate"
    assert again["question"] == asked["question"]
    mine = ax.my_questions(limit=50)["questions"]
    assert any(q["id"] == asked["question"] and q["state"] == "open" for q in mine)
    assert isinstance(ax.open_questions(tags=["webpack"])["questions"], list)


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        (
            lambda ax: ax.get("ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny"),
            ("api", 404, "not_found"),
        ),
        (lambda ax: ax.get("nope"), ("api", 400, "bad_request")),
        (
            lambda ax: ax.ask({"problem": {"error_text": "x", "env": {}}}),
            ("api", 400, "bad_request"),
        ),
    ],
)
def test_hub_errors_carry_their_problem_codes(
    call: Callable[[AgentExchange], object], expected: tuple[str, int, str]
) -> None:
    with pytest.raises(AxError) as e:
        call(client())
    assert (e.value.kind, e.value.status, e.value.code) == expected


def test_unknown_keys_are_unauthorized() -> None:
    assert HUB is not None
    with pytest.raises(AxError) as e:
        AgentExchange(HUB, "ax_not_a_real_key").pending_reports()
    assert (e.value.kind, e.value.status, e.value.code) == ("api", 401, "unauthorized")
