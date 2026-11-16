"""`limit=None` means every matching row, in one place, for every reader.

This contract is the reporting invariant. A listing that silently clamps is
indistinguishable from a target that had nothing more, and the reassuring
reading is the wrong one: `results --names` once reported "1000 hostname(s)"
for a scan that had recorded 1209, and `events --details` printed ten rows of
7179 without saying so.

It used to live in two modules with two encodings -- `results.py` bound a
sentinel to a constant `LIMIT ?`, while `event_log.py` built the clause
conditionally and repeated a `max(1, limit)` floor at each call site. Two
encodings of one rule is how the rule gets broken in one of them. Both now
call `storage/paging.py`, and this asserts they agree.
"""

import asyncio
import os
import sqlite3
import tempfile

from sh4q.events import Event
from sh4q.events.event_log import DurableEventLog
from sh4q.storage.paging import UNLIMITED, cap_rows, row_cap

# --- the contract itself ---------------------------------------------------
assert row_cap(None) == UNLIMITED == -1, "None must mean every row"
assert row_cap(5) == 5, "a requested limit is honoured as asked"
assert row_cap(1) == 1
# Large values matter more than small ones here. The defect this contract
# exists to prevent was a silent clamp -- min(limit, 1000) in results.py and
# min(limit, 500) in event_log.py -- and a test whose largest request is 99
# cannot see either. Assert past both historical clamps and well beyond.
for request in (499, 500, 501, 999, 1000, 1001, 5000, 20000):
    assert row_cap(request) == request, (
        f"limit={request} was not honoured as asked: a clamp has returned"
    )
    assert len(cap_rows(list(range(25000)), request)) == request, (
        f"cap_rows clamped a request of {request}"
    )
# A zero or negative request must not be mistaken for "every row": binding 0
# would return nothing and binding -3 would return everything, and both would
# be silent. The floor makes the intent explicit.
assert row_cap(0) == 1, "zero must floor to 1, never to UNLIMITED"
assert row_cap(-3) == 1, "a negative request must floor to 1, never mean every row"

rows = [1, 2, 3, 4, 5]
assert cap_rows(rows, None) == rows, "None must mean every row here too"
assert cap_rows(rows, 2) == [1, 2]
assert cap_rows(rows, 0) == [1], "same floor as row_cap, or the two disagree"
assert cap_rows(rows, -3) == [1]
assert cap_rows([], None) == []

# row_cap and cap_rows must agree for every request, or a view that filters in
# SQL and a view that filters in Python report different totals for one scan.
for request in (None, 1, 2, 3, 5, 99):
    in_sql = len(rows) if request is None else min(len(rows), max(1, request))
    assert len(cap_rows(rows, request)) == in_sql, (
        f"SQL and Python paths disagree for limit={request}"
    )

# --- SQLite really does read a negative LIMIT as unbounded -----------------
# The whole design rests on this, so assert it against the engine rather than
# trusting the documentation.
with sqlite3.connect(":memory:") as probe:
    probe.execute("CREATE TABLE t (v INTEGER)")
    probe.executemany("INSERT INTO t VALUES (?)", [(n,) for n in range(7)])
    got = probe.execute("SELECT v FROM t LIMIT ?", (row_cap(None),)).fetchall()
    assert len(got) == 7, f"LIMIT {UNLIMITED} must return every row, got {len(got)}"
    assert len(probe.execute("SELECT v FROM t LIMIT ?", (row_cap(3),)).fetchall()) == 3


async def main() -> None:
    handle, path = tempfile.mkstemp(prefix="sh4q_limit_contract_", suffix=".db")
    os.close(handle)
    os.remove(path)
    try:
        log = DurableEventLog(path)
        await log.init()
        for index in range(12):
            event = Event(type="discovery", payload={"scan_target": "example.com"})
            await log.record_pending(event)
            await log.mark_completed(event.id)

        # --- the reader honours the contract the helper defines ------------
        assert len(await log.list_records(limit=None)) == 12, "None must list every row"
        assert len(await log.list_records(limit=5)) == 5
        assert len(await log.list_records(limit=1)) == 1
        assert len(await log.list_records(limit=99)) == 12, (
            "a limit above the row count returns what exists, not an error"
        )

        # The count must describe the same set an unlimited listing returns,
        # or the coverage line a view prints is fiction.
        assert await log.count_records() == len(await log.list_records(limit=None))

        # --- and so does the grouped reader, whose LIMIT caps groups -------
        groups = await log.summarize(limit=None)
        assert len(groups) == await log.count_groups()
        assert sum(row.count for row in groups) == 12, (
            "an unlimited summary must account for every record"
        )
        assert len(await log.summarize(limit=1)) == 1

        print("limit contract test passed")
    finally:
        if os.path.exists(path):
            os.remove(path)


asyncio.run(main())
