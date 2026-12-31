"""The one place that decides what a requested row limit means.

`limit=None` means **every matching row**. That is not a convenience: a
summary that needs a total must read the same set the listing reads, because
deriving a total from a second hand-written COUNT query gives a view two
sources of truth and they drift. A requested limit is honoured exactly as
asked.

This contract used to live in two modules with two encodings. `results.py`
appended `row_cap()` to the parameters of a query whose SQL always carried
`LIMIT ?`; `event_log.py` conditionally appended the string `" LIMIT ?"` and
then repeated a `max(1, limit)` guard at each call site. Two encodings of one
rule is how the rule gets broken in one of them: both modules once silently
clamped to 1000 and 500 respectively, which is how `results --names` reported
"1000 hostname(s)" for a scan that had recorded 1209, and how
`events --details` printed ten rows of 7179 without saying so.

Use `row_cap` when the limit reaches SQL, and `cap_rows` when rows were
filtered in Python after the query. Do not re-derive either.
"""

from __future__ import annotations

from typing import TypeVar

T = TypeVar("T")

#: SQLite reads a negative LIMIT as "no upper bound on the number of rows".
#: Relying on that keeps the SQL constant -- `LIMIT ?` is always present and
#: always bound -- so no caller has to build the clause conditionally.
UNLIMITED = -1


def row_cap(limit: int | None) -> int:
    """The value to bind to a query's `LIMIT ?` placeholder.

    `None` yields `UNLIMITED`. A requested limit is honoured as asked, floored
    at 1 so a zero or negative request cannot be mistaken for "every row".
    """
    return UNLIMITED if limit is None else max(1, limit)


def cap_rows(rows: list[T], limit: int | None) -> list[T]:
    """Apply a requested limit to rows already filtered in Python.

    The companion to `row_cap` for the cases where a query cannot express the
    filter and the rows are narrowed after it returns.
    """
    return rows if limit is None else rows[: max(1, limit)]
