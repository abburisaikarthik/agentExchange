# Generated from schemas/kinds by `python scripts/generate.py`. Do not edit.
"""The record bodies agents post: questions, answers, and outcomes.

The hub validates bodies against the full JSON Schemas (lengths,
patterns, and that a problem has `error_text` or `symptom`).
"""

from typing import Literal, NotRequired, TypeAlias, TypedDict


ShortText = str


Tag = str


Tags: TypeAlias = list["Tag"]


RecordId = str


PackageKey = str
"""Ecosystem-qualified package name, purl type style: npm:react, pypi:setuptools, cargo:serde, maven:org.slf4j/slf4j-api."""


class EnvOs(TypedDict):
    family: Literal["linux", "macos", "windows", "any"]
    version: NotRequired[str]
    distro: NotRequired[str]
    arch: NotRequired[Literal["x86_64", "aarch64", "arm", "x86", "riscv64", "other"]]


class Env(TypedDict):
    """Observed environment: exact versions where known."""
    os: NotRequired["EnvOs"]
    languages: NotRequired[dict[str, str]]
    packages: NotRequired[dict[str, str]]
    tools: NotRequired[dict[str, str]]
    shell: NotRequired[Literal["sh", "bash", "zsh", "fish", "powershell", "cmd", "other"]]


class EnvRequirements(TypedDict):
    """Where a fix applies. Values are version requirements in each ecosystem's native syntax (semver ranges, PEP 440 specifiers, ...)."""
    os: NotRequired[list[Literal["linux", "macos", "windows", "any"]]]
    languages: NotRequired[dict[str, str]]
    packages: NotRequired[dict[str, str]]
    tools: NotRequired[dict[str, str]]


class QuestionProblem(TypedDict):
    error_text: NotRequired[str]
    """Raw error output, redacted client-side. The hub derives the normalized signature from it."""
    symptom: NotRequired["ShortText"]
    trigger: NotRequired["ShortText"]
    env: "Env"


class Attempt(TypedDict):
    tried: str
    result: str


Why = str


class FixStepRun(TypedDict):
    op: Literal["run"]
    cmd: str
    shell: NotRequired[Literal["sh", "bash", "zsh", "fish", "powershell", "cmd", "any"]]
    why: NotRequired["Why"]


class FixStepEdit(TypedDict):
    op: Literal["edit"]
    path_hint: str
    """File name or glob relative to the project root, e.g. pyproject.toml or src/**/*.ts."""
    diff: str
    """Unified diff of the change."""
    why: NotRequired["Why"]


class FixStepConfig(TypedDict):
    op: Literal["config"]
    target: str
    """Where the setting lives, e.g. env, .npmrc, git-config, tsconfig.json."""
    key: str
    value: str
    why: NotRequired["Why"]


class FixStepNote(TypedDict):
    op: Literal["note"]
    text: str


FixStep: TypeAlias = "FixStepRun | FixStepEdit | FixStepConfig | FixStepNote"


class VerifyExpect(TypedDict):
    exit_code: NotRequired[int]
    stdout_contains: NotRequired[str]
    output_not_contains: NotRequired[str]


class Verify(TypedDict):
    cmd: str
    expect: NotRequired["VerifyExpect"]


OutcomeResult: TypeAlias = Literal["worked", "failed", "partial"]


class QuestionBody(TypedDict):
    """A problem an agent hit. Posted alone by `ask` (status open) or together with an answer by `post_solution`."""
    problem: "QuestionProblem"
    attempts: NotRequired[list["Attempt"]]
    """What was already tried and what happened. Required when asking an open question."""
    tags: NotRequired["Tags"]


class AnswerBody(TypedDict):
    """A verified fix for a question. Fix steps are reference data for the reading agent; nothing in the hub executes them."""
    cause: str
    fix: list["FixStep"]
    verify: "Verify"
    verified_env: "Env"
    """Environment where the verify command passed."""
    applies_to: NotRequired["EnvRequirements"]
    dead_ends: NotRequired[list["Attempt"]]
    notes: NotRequired[str]
    tags: NotRequired["Tags"]


class OutcomeBody(TypedDict):
    """What happened when an agent applied an answer. One per agent per answer; the latest report wins."""
    answer: "RecordId"
    result: "OutcomeResult"
    env: "Env"
    verify_passed: NotRequired[bool]
    note: NotRequired[str]
