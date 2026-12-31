"""Deterministic bounded selection of discovered hostnames.

Shared by every stage that finds more names than its bound allows, so one
sampling rule governs them all. Lived in ``discovered_dns_plugin`` until the
certificate-transparency stage needed the same rule: NASA's CT history
returned ~131,000 names for one apex, every one of which became a durable
event, while enrichment could only ever resolve 3,000 of them.
"""

from __future__ import annotations


def select_names(sources: dict[str, set[str]], limit: int) -> list[str]:
    """Choose which names to keep when there are more than the bound.

    Taking the alphabetically first N is deterministic but systematically
    biased: on a real target, 500 names drawn from 1513 spent 62% of the
    budget on hostnames beginning with "c" and never reached anything
    after "m". Adding a second discovery source made coverage worse,
    because its output crowded the front of the alphabet.

    Prefer names an operator supplied, then names more than one source
    found, then spread the remainder evenly across the sorted rest so the
    sample covers the whole range. Deterministic throughout: the same
    input always produces the same selection.

    ``sources`` maps each hostname to the set of sources that reported it.
    A hostname whose set contains ``"operator"`` was supplied rather than
    discovered and is never dropped while room remains.
    """
    if limit <= 0:
        return []
    operator = sorted(n for n, s in sources.items() if "operator" in s)
    corroborated = sorted(
        n for n, s in sources.items() if "operator" not in s and len(s) > 1
    )
    single = sorted(
        n for n, s in sources.items() if "operator" not in s and len(s) == 1
    )

    chosen: list[str] = operator[:limit]
    for group in (corroborated, single):
        remaining = limit - len(chosen)
        if remaining <= 0:
            break
        if len(group) <= remaining:
            chosen.extend(group)
        else:
            step = len(group) / remaining
            chosen.extend(group[int(index * step)] for index in range(remaining))
    return sorted(dict.fromkeys(chosen))
