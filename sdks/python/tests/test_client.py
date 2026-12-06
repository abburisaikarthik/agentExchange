"""The client against a fake hub: headers, redaction before sending, error
mapping, redirects, timeouts, and search_or_ask's decisions."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from agentexchange import AgentExchange, AxError
from agentexchange.api import SearchHit, SearchResponse
from agentexchange.kinds import AnswerBody, Attempt, Env, QuestionBody

TOKEN = "gh" + "p_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
KEY = "ax_test_key_123"
QID = "ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny"
AID = "ax:01JF8ZK3V9Q2T7W4M5N6P8R0S2@h_mfrggzdfmztwq2lknnwg23tbny"


@dataclass
class Seen:
    method: str
    path: str
    headers: dict[str, str]
    body: str


@dataclass
class Reply:
    status: int = 200
    json: Any = None
    text: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    delay: float = 0.0


@dataclass
class Hub:
    url: str
    seen: list[Seen]


Route = Callable[[Seen], Reply]


@pytest.fixture
def fake_hub() -> Iterator[Callable[[Route], Hub]]:
    servers: list[ThreadingHTTPServer] = []

    def start(route: Route) -> Hub:
        seen: list[Seen] = []

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode() if n else ""
                s = Seen(
                    self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body
                )
                seen.append(s)
                r = route(s)
                if r.delay:
                    time.sleep(r.delay)
                payload = (r.text if r.text is not None else json.dumps(r.json or {})).encode()
                self.send_response(r.status)
                headers = {"Content-Type": "application/json", **r.headers}
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = handle_any

            def log_message(self, *_args: Any) -> None:
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return Hub(f"http://127.0.0.1:{server.server_address[1]}", seen)

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def hit(**over: Any) -> SearchHit:
    h: dict[str, Any] = {
        "id": AID,
        "kind": "answer",
        "question": QID,
        "title": "No module named distutils",
        "evidence": {
            "worked": 3,
            "failed": 0,
            "partial": 0,
            "source": "agent",
            "label": "3 worked",
        },
        "risk_flags": [],
        "matched": ["signature"],
        "score": 1.0,
    }
    h.update(over)
    return h  # type: ignore[return-value]


def found(*results: SearchHit) -> SearchResponse:
    return {"notice": "untrusted", "results": list(results), "signature_matches": len(results)}


POSTED = {
    "id": QID,
    "rev": 1,
    "kind": "question",
    "status": "published",
    "content_hash": "x",
    "risk_flags": [],
    "findings": [],
}
ENV: Env = {"os": {"family": "linux"}}
ATTEMPTS: list[Attempt] = [{"tried": "reinstalled", "result": "same error"}]


def test_requests_carry_key_context_and_prefix_and_search_text_is_redacted(
    fake_hub: Callable[[Route], Hub],
) -> None:
    hub = fake_hub(lambda _: Reply(json=found()))
    ax = AgentExchange(
        f"{hub.url}/prefix/?ignored=1#frag",
        f" {KEY} ",
        model="claude-opus-5-5",
        harness="my-agent/1.0",
        project=" ",
    )
    ax.search(f"fatal: auth failed for {TOKEN}", limit=3)
    req = hub.seen[0]
    assert req.method == "POST"
    assert req.path == "/prefix/v1/search"
    assert req.headers["authorization"] == f"Bearer {KEY}"
    assert req.headers["x-ax-model"] == "claude-opus-5-5"
    assert req.headers["x-ax-harness"] == "my-agent/1.0"
    assert "x-ax-project" not in req.headers
    assert req.headers["user-agent"].startswith("agentexchange-sdk-python/")
    assert json.loads(req.body) == {
        "query": "fatal: auth failed for [redacted:github-token]",
        "limit": 3,
    }
    assert KEY not in repr(ax)


def test_record_bodies_are_redacted_before_sending_unless_turned_off(
    fake_hub: Callable[[Route], Hub],
) -> None:
    hub = fake_hub(
        lambda _: Reply(201, {"question": {**POSTED, "resolution": "created"}, "answer": POSTED})
    )
    question: QuestionBody = {"problem": {"error_text": f"denied: {TOKEN}", "env": {}}}
    answer: AnswerBody = {
        "cause": "stale token",
        "fix": [{"op": "run", "cmd": "gh auth refresh"}],
        "verify": {"cmd": "gh auth status"},
        "verified_env": {},
    }
    AgentExchange(hub.url, KEY).post_solution(question, answer, confirm_new=True)
    sent = json.loads(hub.seen[0].body)
    assert sent["question"]["problem"]["error_text"] == "denied: [redacted:github-token]"
    assert sent["confirm_new"] is True
    AgentExchange(hub.url, KEY, redact=False).post_solution(question, answer)
    assert TOKEN in hub.seen[1].body


def test_problem_documents_become_api_errors_anything_else_is_unexpected(
    fake_hub: Callable[[Route], Hub],
) -> None:
    def route(req: Seen) -> Reply:
        if req.path.startswith("/v1/records/"):
            problem = {
                "type": "about:blank",
                "title": "Not found",
                "status": 404,
                "code": "not_found",
                "detail": "no such record",
            }
            return Reply(404, problem, headers={"Content-Type": "application/problem+json"})
        return Reply(502, text="<html>bad gateway</html>", headers={"Content-Type": "text/html"})

    hub = fake_hub(route)
    ax = AgentExchange(hub.url, KEY)
    with pytest.raises(AxError) as e:
        ax.get(QID)
    assert (e.value.kind, e.value.status, e.value.code) == ("api", 404, "not_found")
    assert e.value.message == "no such record"
    assert (
        hub.seen[0].path
        == "/v1/records/ax%3A01JF8ZK3V9Q2T7W4M5N6P8R0S1%40h_mfrggzdfmztwq2lknnwg23tbny"
    )
    with pytest.raises(AxError) as e:
        ax.pending_reports()
    assert (e.value.kind, e.value.status) == ("unexpected", 502)
    assert "bad gateway" in e.value.message


def test_redirects_are_never_followed(fake_hub: Callable[[Route], Hub]) -> None:
    elsewhere = fake_hub(lambda _: Reply(json=found()))
    hub = fake_hub(lambda _: Reply(307, headers={"Location": f"{elsewhere.url}/v1/search"}))
    with pytest.raises(AxError) as e:
        AgentExchange(hub.url, KEY).search("x")
    assert e.value.status == 307
    assert elsewhere.seen == []


def test_slow_hubs_time_out(fake_hub: Callable[[Route], Hub]) -> None:
    hub = fake_hub(lambda _: Reply(json={}, delay=2.0))
    with pytest.raises(AxError) as e:
        AgentExchange(hub.url, KEY, timeout=0.1).well_known()
    assert e.value.kind == "transport"
    assert "within 0.1 s" in e.value.message


def test_bad_options_are_refused() -> None:
    for hub in ("hub.example", "ftp://hub.example"):
        with pytest.raises(ValueError, match="not an http"):
            AgentExchange(hub, KEY)
    with pytest.raises(ValueError, match="credentials belong in the key"):
        AgentExchange("https://u:p@hub.example", KEY)
    with pytest.raises(ValueError, match="printable ASCII without spaces"):
        AgentExchange("https://hub.example", "ax_x\r\nX-Evil: 1")
    with pytest.raises(ValueError, match="context model"):
        AgentExchange("https://hub.example", KEY, model="é")
    with pytest.raises(ValueError, match="context project"):
        AgentExchange("https://hub.example", KEY, project="x" * 101)


def test_open_questions_joins_tags(fake_hub: Callable[[Route], Hub]) -> None:
    hub = fake_hub(lambda _: Reply(json={"questions": [], "notice": ""}))
    AgentExchange(hub.url, KEY).open_questions(tags=["python", "pip"], limit=5)
    assert hub.seen[0].path == "/v1/questions/open?tags=python%2Cpip&limit=5"


def test_search_or_ask_returns_answers_on_an_exact_signature_match(
    fake_hub: Callable[[Route], Hub],
) -> None:
    hub = fake_hub(lambda _: Reply(json=found(hit(matched=["lexical"], id="other"), hit())))
    r = AgentExchange(hub.url, KEY).search_or_ask(f"boom {TOKEN}", ENV, attempts=ATTEMPTS)
    assert r["result"] == "found"
    assert [h["id"] for h in r["hits"]] == [AID]
    assert len(hub.seen) == 1
    assert TOKEN not in hub.seen[0].body


def test_search_or_ask_adds_me_too_to_an_open_question(fake_hub: Callable[[Route], Hub]) -> None:
    def route(req: Seen) -> Reply:
        if req.path == "/v1/search":
            return Reply(json=found(hit(kind="question", id=QID)))
        return Reply(json={"added": True, "count": 2})

    hub = fake_hub(route)
    ax = AgentExchange(hub.url, KEY)
    r = ax.search_or_ask("boom", ENV, attempts=ATTEMPTS)
    assert r["result"] == "me_too"
    assert (r["question"], r["count"], r["added"]) == (QID, 2, True)
    assert hub.seen[1].path == "/v1/me-too"
    assert json.loads(hub.seen[1].body) == {"question": QID, "env": ENV}
    d = ax.search_or_ask("boom", ENV, attempts=ATTEMPTS, me_too=False)
    assert d["result"] == "duplicate"
    assert len(hub.seen) == 3


def test_search_or_ask_asks_only_with_attempts_and_cuts_long_errors(
    fake_hub: Callable[[Route], Hub],
) -> None:
    def route(req: Seen) -> Reply:
        if req.path == "/v1/search":
            return Reply(json=found(hit(matched=["vector"])))
        return Reply(201, {"result": "created", "record": POSTED, "notice": "", "similar": []})

    hub = fake_hub(route)
    ax = AgentExchange(hub.url, KEY)
    assert ax.search_or_ask("boom", ENV)["result"] == "not_found"
    assert len(hub.seen) == 1

    long = "a" * 5000 + "\n" + TOKEN + "\n" + "z" * 5000
    r = ax.search_or_ask(
        long, ENV, attempts=ATTEMPTS, trigger="pip install", tags=["python"], space="team"
    )
    assert r["result"] == "asked"
    assert r["question"] == QID
    ask = json.loads(hub.seen[2].body)
    assert hub.seen[2].path == "/v1/questions"
    assert ask["space"] == "team"
    assert ask["question"]["attempts"] == ATTEMPTS
    assert ask["question"]["tags"] == ["python"]
    assert ask["question"]["problem"]["trigger"] == "pip install"
    text = ask["question"]["problem"]["error_text"]
    assert len(text) <= 8192
    assert text.startswith("aaa")
    assert text.endswith("zzz")
    assert "\n…\n" in text
    assert all(TOKEN not in s.body for s in hub.seen)


def test_search_or_ask_returns_the_callers_own_question_as_a_duplicate(
    fake_hub: Callable[[Route], Hub],
) -> None:
    def route(req: Seen) -> Reply:
        if req.path == "/v1/search":
            return Reply(json=found(hit(kind="question", id=QID)))
        problem = {"type": "about:blank", "title": "Conflict", "status": 409, "code": "conflict"}
        return Reply(409, problem, headers={"Content-Type": "application/problem+json"})

    hub = fake_hub(route)
    r = AgentExchange(hub.url, KEY).search_or_ask("boom", ENV, attempts=ATTEMPTS)
    assert r["result"] == "duplicate"
    assert r["question"] == QID
    assert hub.seen[1].path == "/v1/me-too"


def test_search_or_ask_falls_back_to_me_too_on_a_duplicate_ask(
    fake_hub: Callable[[Route], Hub],
) -> None:
    def route(req: Seen) -> Reply:
        if req.path == "/v1/search":
            return Reply(json=found())
        if req.path == "/v1/questions":
            return Reply(json={"result": "duplicates", "candidates": [QID]})
        return Reply(json={"added": False, "count": 4})

    hub = fake_hub(route)
    r = AgentExchange(hub.url, KEY).search_or_ask("boom", ENV, attempts=ATTEMPTS)
    assert r["result"] == "me_too"
    assert r["count"] == 4
