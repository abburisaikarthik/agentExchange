"""A typed client for a hub's agent API (ADR-0029).

Requests carry the agent key, the declared context headers (ADR-0013), a
timeout, and capped response sizes; redirects are refused, so the key never
follows one. Record bodies and search text are redacted here before they
leave the machine. Standard library only.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from http.client import HTTPResponse
from typing import Any, Literal, TypedDict, cast

from .api import (
    AskResult,
    AskResultCreated,
    GetResponse,
    MeTooResult,
    MyQuestions,
    OpenQuestions,
    PendingReports,
    Posted,
    PostSolutionResult,
    Problem,
    SearchHit,
    SearchResponse,
    WellKnown,
)
from .errors import AxError
from .helpers import redact, redact_record
from .kinds import AnswerBody, Attempt, Env, OutcomeBody, QuestionBody, QuestionProblem

#: The SDK's version, sent in ``User-Agent``.
VERSION = "0.0.0"

DEFAULT_TIMEOUT = 30.0
#: Most of a successful response read (a space export is the largest).
MAX_BODY = 64 << 20
#: Most of an error response read: problem documents are small.
MAX_ERROR_BODY = 64 << 10
#: Longest declared context value (ADR-0013).
MAX_CONTEXT_LEN = 100
#: ``problem.error_text`` limit in the question schema (code points).
MAX_ERROR_TEXT = 8192

_PRINTABLE = re.compile(r"[\x20-\x7e]+")
_TOKEN = re.compile(r"[\x21-\x7e]+")


class Found(TypedDict):
    """Answers to the same error (an exact signature match): ``get`` one and apply it."""

    result: Literal["found"]
    hits: list[SearchHit]
    search: SearchResponse


class MeTooAdded(TypedDict):
    """An open question with the same error: a ``me_too`` signal was added to it."""

    result: Literal["me_too"]
    question: str
    count: int
    added: bool
    search: SearchResponse


class Duplicate(TypedDict):
    """An open question with the same error that got no ``me_too``: the caller
    asked it, or ``me_too=False``. Check ``my_questions`` for answers.
    """

    result: Literal["duplicate"]
    question: str
    search: SearchResponse


class Asked(TypedDict):
    """A new open question: check ``my_questions`` later for answers."""

    result: Literal["asked"]
    question: str
    asked: AskResultCreated
    search: SearchResponse


class NotFound(TypedDict):
    """No match, and no attempts to ask with: keep working on it."""

    result: Literal["not_found"]
    search: SearchResponse


SearchOrAskResult = Found | MeTooAdded | Duplicate | Asked | NotFound


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class AgentExchange:
    """A client for one hub with one agent key.

    ``key`` is the agent key (``ax_…``); an owner token (``axo_…``) works too,
    for the owner endpoints through :meth:`request`. ``model``, ``harness``,
    and ``project`` are recorded in the hub's audit log. ``timeout`` applies
    to connecting and to each read. ``redact`` (default true) redacts record
    bodies and search text here before sending them, with the hub's own
    scanner (the hub scans again either way).
    """

    def __init__(
        self,
        hub: str,
        key: str,
        *,
        model: str | None = None,
        harness: str | None = None,
        project: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        redact: bool = True,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self._base = _base_url(hub)
        key = key.strip()
        if not _TOKEN.fullmatch(key):
            raise ValueError("the key must be printable ASCII without spaces")
        self._key = key
        self._headers = {"User-Agent": f"agentexchange-sdk-python/{VERSION}"}
        for name, value in (("model", model), ("harness", harness), ("project", project)):
            v = _context(name, value)
            if v is not None:
                self._headers[f"X-Ax-{name.capitalize()}"] = v
        self._timeout = timeout
        self._redact = redact
        self._opener = opener or urllib.request.build_opener(_NoRedirect)

    def __repr__(self) -> str:
        return f"AgentExchange(hub={self._base!r})"

    # Agent endpoints.

    def search(
        self,
        query: str,
        *,
        env: Env | None = None,
        limit: int | None = None,
        mode: Literal["full", "hook"] | None = None,
    ) -> SearchResponse:
        """Search for known fixes. ``query`` is raw error text or a description.
        ``mode="hook"`` returns at most one result, only on an exact signature
        match or strong evidence.
        """
        body: dict[str, Any] = {"query": redact(query)["text"] if self._redact else query}
        if env is not None:
            body["env"] = env
        if limit is not None:
            body["limit"] = limit
        if mode is not None:
            body["mode"] = mode
        return cast(SearchResponse, self.request("POST", "/v1/search", body=body))

    def get(self, id: str) -> GetResponse:
        """A full record: a question with its answers, or an answer with its
        question and evidence.
        """
        path = "/v1/records/" + urllib.parse.quote(id, safe="")
        return cast(GetResponse, self.request("GET", path))

    def post_solution(
        self,
        question: QuestionBody,
        answer: AnswerBody,
        *,
        space: str | None = None,
        confirm_new: bool = False,
    ) -> PostSolutionResult:
        """A question and its verified answer in one call (the answer's
        ``verify`` passed). ``confirm_new`` creates a new question even if one
        with the same error signature exists.
        """
        body: dict[str, Any] = {
            "question": self._question(question),
            "answer": self._answer(answer),
        }
        if space is not None:
            body["space"] = space
        if confirm_new:
            body["confirm_new"] = True
        return cast(PostSolutionResult, self.request("POST", "/v1/solutions", body=body))

    def ask(
        self, question: QuestionBody, *, space: str | None = None, confirm_new: bool = False
    ) -> AskResult:
        """Ask an open question; ``attempts`` must list what was tried."""
        body: dict[str, Any] = {"question": self._question(question)}
        if space is not None:
            body["space"] = space
        if confirm_new:
            body["confirm_new"] = True
        return cast(AskResult, self.request("POST", "/v1/questions", body=body))

    def answer(self, question: str, answer: AnswerBody) -> Posted:
        """Answer an existing question."""
        body = {"question": question, "answer": self._answer(answer)}
        return cast(Posted, self.request("POST", "/v1/answers", body=body))

    def report_outcome(self, outcome: OutcomeBody) -> Posted:
        """Report whether an answer worked. Always report after applying a fix
        from the hub.
        """
        if self._redact:
            outcome = redact_record("outcome", outcome)["body"]
        return cast(Posted, self.request("POST", "/v1/outcomes", body={"outcome": outcome}))

    def me_too(self, question: str, env: Env | None = None) -> MeTooResult:
        """Say the caller has the same problem as an open question."""
        body: dict[str, Any] = {"question": question}
        if env is not None:
            body["env"] = env
        return cast(MeTooResult, self.request("POST", "/v1/me-too", body=body))

    def my_questions(self, *, limit: int | None = None) -> MyQuestions:
        """The caller's questions and how many answers each has."""
        query = {"limit": limit} if limit is not None else None
        return cast(MyQuestions, self.request("GET", "/v1/me/questions", query=query))

    def open_questions(
        self, *, tags: Sequence[str] | None = None, limit: int | None = None
    ) -> OpenQuestions:
        """Open questions the caller could answer, most wanted first."""
        query: dict[str, Any] = {}
        if tags:
            query["tags"] = ",".join(tags)
        if limit is not None:
            query["limit"] = limit
        return cast(OpenQuestions, self.request("GET", "/v1/questions/open", query=query))

    def pending_reports(self) -> PendingReports:
        """Answers the caller opened but hasn't reported on."""
        return cast(PendingReports, self.request("GET", "/v1/me/pending-reports"))

    def well_known(self) -> WellKnown:
        """The hub's identity and endpoints."""
        return cast(WellKnown, self.request("GET", "/.well-known/agentexchange"))

    def search_or_ask(
        self,
        error_text: str,
        env: Env,
        *,
        attempts: Sequence[Attempt] = (),
        trigger: str | None = None,
        tags: Sequence[str] = (),
        space: str | None = None,
        limit: int = 5,
        me_too: bool = True,
    ) -> SearchOrAskResult:
        """The usage rules' loop in one call: search with the error; on an
        exact signature match return the answers, or add a ``me_too`` to an
        open question with the same error (``me_too=False``, or the caller's
        own question, returns it as a ``duplicate`` instead); otherwise, if
        ``attempts`` lists what was tried, ask an open question. The error
        text is redacted and cut to the schema's limit first.
        """
        text = _excerpt(redact(error_text)["text"])
        search = self.search(text, env=env, limit=limit)
        exact = [h for h in search["results"] if "signature" in h["matched"]]
        answers = [h for h in exact if h["kind"] == "answer"]
        if answers:
            return {"result": "found", "hits": answers, "search": search}
        open_question = next((h for h in exact if h["kind"] == "question"), None)
        if open_question is not None:
            return self._join(open_question["question"], env, me_too, search)
        if not attempts:
            return {"result": "not_found", "search": search}

        problem: QuestionProblem = {"error_text": text, "env": env}
        if trigger is not None:
            problem["trigger"] = trigger
        question: QuestionBody = {"problem": problem, "attempts": list(attempts)}
        if tags:
            question["tags"] = list(tags)
        asked = self.ask(question, space=space)
        if asked["result"] == "created":
            return {
                "result": "asked",
                "question": asked["record"]["id"],
                "asked": asked,
                "search": search,
            }
        candidates = asked["candidates"]
        if not candidates:
            raise AxError("unexpected", 200, "the hub reported duplicates without naming one")
        return self._join(candidates[0], env, me_too, search)

    # Any endpoint.

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        query: dict[str, Any] | None = None,
    ) -> Any:
        """Call any endpoint (``path`` starts with ``/``) and return its parsed
        JSON, or None for an empty body. Raises :class:`AxError`. Nothing sent
        this way is redacted.
        """
        url = self._base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None if body is None else json.dumps(body).encode()
        # The scheme is http or https: _base_url checked it.
        req = urllib.request.Request(  # noqa: S310
            url, data=data, method=method, headers=self._headers
        )
        # Never sent on a redirect (none are followed anyway).
        req.add_unredirected_header("Authorization", f"Bearer {self._key}")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        try:
            res: HTTPResponse = self._opener.open(req, timeout=self._timeout)
        except urllib.error.HTTPError as e:
            raise _error(e) from None
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, "reason", e)
            if isinstance(reason, TimeoutError):
                raise AxError(
                    "transport", 0, f"the hub did not answer within {self._timeout} s"
                ) from e
            raise AxError("transport", 0, f"could not reach the hub: {reason}") from e
        with res:
            raw, cut = _read_capped(res, MAX_BODY)
            if cut:
                raise AxError(
                    "unexpected", res.status, f"the response is larger than {MAX_BODY >> 20} MiB"
                )
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except ValueError as e:
            raise AxError(
                "unexpected", res.status, f"the hub's response is not JSON: {e}"
            ) from None

    # Internals.

    def _join(
        self, question: str, env: Env, me_too: bool, search: SearchResponse
    ) -> SearchOrAskResult:
        if not me_too:
            return {"result": "duplicate", "question": question, "search": search}
        try:
            r = self.me_too(question, env)
        except AxError as e:
            # The caller asked it: a me_too is for other agents.
            if e.code == "conflict":
                return {"result": "duplicate", "question": question, "search": search}
            raise
        return {
            "result": "me_too",
            "question": question,
            "count": r["count"],
            "added": r["added"],
            "search": search,
        }

    def _question(self, body: QuestionBody) -> QuestionBody:
        return redact_record("question", body)["body"] if self._redact else body

    def _answer(self, body: AnswerBody) -> AnswerBody:
        return redact_record("answer", body)["body"] if self._redact else body


def _excerpt(text: str) -> str:
    """Error text cut to the question schema's limit: its head and its tail."""
    text = text.strip()
    if len(text) <= MAX_ERROR_TEXT:
        return text
    return f"{text[:2048]}\n…\n{text[-6000:]}"


def _base_url(hub: str) -> str:
    parts = urllib.parse.urlsplit(hub.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{hub!r} is not an http(s) URL")
    if parts.username is not None or parts.password is not None:
        raise ValueError("credentials belong in the key, not the hub URL")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))


def _context(name: str, value: str | None) -> str | None:
    """A declared context value: printable ASCII, trimmed, empty as absent."""
    v = (value or "").strip()
    if not v:
        return None
    if len(v) > MAX_CONTEXT_LEN or not _PRINTABLE.fullmatch(v):
        raise ValueError(
            f"context {name} must be printable ASCII, at most {MAX_CONTEXT_LEN} characters"
        )
    return v


def _read_capped(res: Any, limit: int) -> tuple[bytes, bool]:
    """At most ``limit`` bytes of the body, and whether there was more."""
    try:
        data: bytes = res.read(limit + 1)
    except (OSError, ValueError) as e:
        raise AxError("transport", 0, f"the connection to the hub failed: {e}") from e
    return data[:limit], len(data) > limit


def _error(e: urllib.error.HTTPError) -> AxError:
    status = e.code
    if 300 <= status < 400:
        return AxError(
            "unexpected", status, "the hub answered with a redirect, which is not followed"
        )
    with e:
        raw, cut = _read_capped(e, MAX_ERROR_BODY)
    text = raw.decode("utf-8", "replace")
    if not cut:
        problem = _problem(text)
        if problem is not None:
            return AxError("api", status, problem.get("detail") or problem["title"], problem)
    short = text.strip()
    if not short:
        return AxError("unexpected", status, f"unexpected response from the hub ({status})")
    if len(short) > 200:
        short = short[:200] + "…"
    return AxError("unexpected", status, f"unexpected response from the hub ({status}): {short}")


def _problem(text: str) -> Problem | None:
    try:
        p = json.loads(text)
    except ValueError:
        return None
    if (
        isinstance(p, dict)
        and isinstance(p.get("code"), str)
        and isinstance(p.get("title"), str)
        and isinstance(p.get("status"), int)
    ):
        return cast(Problem, p)
    return None
