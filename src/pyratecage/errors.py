"""Structured exceptions used by pyratecage."""

from __future__ import annotations

from typing import Any, Dict, Optional


class RateCageError(ValueError):
    """A validation or state error with a stable machine-readable code."""

    def __init__(
        self,
        code: str,
        reason: str,
        *,
        field: Optional[str] = None,
        limit: Optional[int] = None,
        actual: Optional[int] = None,
    ) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.field = field
        self.limit = limit
        self.actual = actual

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "name": type(self).__name__,
            "code": self.code,
            "reason": self.reason,
            "message": str(self),
        }
        if self.field is not None:
            output["field"] = self.field
        if self.limit is not None:
            output["limit"] = self.limit
        if self.actual is not None:
            output["actual"] = self.actual
        return output


__all__ = ["RateCageError"]
