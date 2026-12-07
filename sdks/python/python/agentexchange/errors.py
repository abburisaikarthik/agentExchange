"""Errors talking to a hub."""

from __future__ import annotations

from typing import Literal

from .api import Problem

ErrorKind = Literal["api", "unexpected", "transport"]


class AxError(Exception):
    """What went wrong talking to the hub.

    - ``api``: the hub answered with a problem document (``problem``, ``code``);
    - ``unexpected``: it answered with something else, or too much;
    - ``transport``: it could not be reached, or did not answer in time.

    The message and ``problem`` hold hub-supplied text: escape them with
    ``clean_text`` before showing them.
    """

    def __init__(
        self,
        kind: ErrorKind,
        status: int,
        message: str,
        problem: Problem | None = None,
    ) -> None:
        super().__init__(message)
        self.kind: ErrorKind = kind
        #: HTTP status, or 0 for a transport failure.
        self.status = status
        #: The problem document, for ``api`` errors.
        self.problem = problem

    @property
    def code(self) -> str | None:
        """The problem's stable code (``not_found``, ``forbidden``, ...), if any."""
        return self.problem["code"] if self.problem is not None else None

    @property
    def message(self) -> str:
        return str(self.args[0]) if self.args else ""
