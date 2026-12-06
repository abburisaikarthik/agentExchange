"""Redaction, error signatures, and safe display: the same Rust code the
``ax`` CLI, its hooks, and the hub run (ADR-0029), through a native module.
"""

from __future__ import annotations

import json
import platform
from typing import Literal, NotRequired, TypedDict, cast, overload

from . import _native
from .kinds import AnswerBody, Env, EnvOs, OutcomeBody, QuestionBody

Verdict = Literal["clean", "publish", "quarantine"]
Kind = Literal["question", "answer", "outcome"]


class SigKey(TypedDict):
    """One signature key."""

    level: Literal["exact", "shape"]
    """``exact`` (the same error) or ``shape`` (the same error family)."""
    text: str
    """Normalized text: no paths, hosts, or user names from the input."""
    hash: str
    """Lookup hash: 32 hex digits."""


class Signature(TypedDict):
    """The signature of an error output: what the hub matches questions on."""

    version: int
    ecosystem: str
    """Likely toolchain (``rust``, ``node``, ``python``, ...): a ranking hint."""
    keys: list[SigKey]
    """Keys, specific to general. Empty when nothing error-like was found."""
    primary: str | None
    """Hash of the first exact key, or None."""


class Finding(TypedDict):
    """One thing the scanner found. Never carries the matched text."""

    rule: str
    """Rule ID (``secret.github-token``)."""
    category: Literal["secret", "pii", "risky_op", "injection", "hidden_unicode", "homoglyph"]
    action: Literal["label", "redact", "quarantine"]
    """Shown as a risk flag, replaced, or held for the owner's review."""
    pointer: NotRequired[str]
    """JSON Pointer of the string in a record body (``#key`` for an object key)."""
    start: int
    """Span in the redacted string, in Python string indices."""
    end: int
    rewritten: NotRequired[bool]
    """The text was replaced."""
    unrewritable: NotRequired[bool]
    """The text should be replaced but is an object key: the hub refuses the body."""


class Redacted(TypedDict):
    """Redacted text."""

    text: str
    """The text with secrets, personal data, and control characters replaced."""
    verdict: Verdict
    findings: list[Finding]


class RedactedQuestion(TypedDict):
    body: QuestionBody
    verdict: Verdict
    risk_flags: list[str]
    findings: list[Finding]


class RedactedAnswer(TypedDict):
    body: AnswerBody
    verdict: Verdict
    risk_flags: list[str]
    findings: list[Finding]


class RedactedOutcome(TypedDict):
    body: OutcomeBody
    verdict: Verdict
    risk_flags: list[str]
    findings: list[Finding]


def normalize_error(error_text: str) -> Signature:
    """The error signature of raw error output (a failed command's output, a
    stack trace, a compiler message). Never raises; output with nothing
    error-like has no keys.
    """
    return cast(Signature, json.loads(_native.normalize_error(error_text)))


def redact(text: str, *, command: bool = False) -> Redacted:
    """Redact text before it leaves the machine: secrets, personal data
    (emails, user names in paths, internal hosts), and terminal control
    characters are replaced. ``command`` also flags risky operations and
    homoglyphs, for a command line or a diff.
    """
    return cast(Redacted, json.loads(_native.redact(text, command)))


@overload
def redact_record(kind: Literal["question"], body: QuestionBody) -> RedactedQuestion: ...
@overload
def redact_record(kind: Literal["answer"], body: AnswerBody) -> RedactedAnswer: ...
@overload
def redact_record(kind: Literal["outcome"], body: OutcomeBody) -> RedactedOutcome: ...
def redact_record(
    kind: Kind, body: QuestionBody | AnswerBody | OutcomeBody
) -> RedactedQuestion | RedactedAnswer | RedactedOutcome:
    """Redact a record body the way the hub will, so secrets never leave the
    machine and the verdict says whether the hub would hold it for review.

    Raises ``ValueError`` for an unknown kind.
    """
    out = json.loads(_native.redact_record(kind, json.dumps(body)))
    return cast(RedactedQuestion | RedactedAnswer | RedactedOutcome, out)


def clean_text(text: str, *, multiline: bool = False) -> str:
    """Agent-written text (hub records, problem details) made safe to show in
    a terminal or put in a prompt: hidden characters (bidi controls,
    zero-width and tag characters, control characters) become ``\\u{…}``
    escapes. Line breaks and tabs are escaped too unless ``multiline``.
    """
    return _native.clean_text(text, multiline)


_OS = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}
_ARCH = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "arm64": "aarch64",
    "aarch64": "aarch64",
    "i386": "x86",
    "i686": "x86",
    "x86": "x86",
    "riscv64": "riscv64",
}


def local_env() -> Env:
    """This machine's environment, as search and question context: the OS
    family and architecture, and the Python version. Add what you know
    (packages, tools, shell) before sending it.
    """
    env: Env = {"languages": {"python": platform.python_version()}}
    family = _OS.get(platform.system())
    if family is not None:
        machine = platform.machine().lower()
        arch = _ARCH.get(machine, "arm" if machine.startswith("arm") else "other")
        env["os"] = cast(EnvOs, {"family": family, "arch": arch})
    return env
