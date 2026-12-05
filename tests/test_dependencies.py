from sh4q.dependencies import Dependency, format_missing, missing_dependencies


missing = [Dependency("waybackurls", "waybackurls", "install command")]
message = format_missing(missing)
assert "waybackurls" in message
assert "sh4q doctor" in message
assert "install command" in message

selected = missing_dependencies(subfinder=False, httpx=False, url_history=False, katana=False)
assert selected == []
print("dependency diagnostics test passed")


# --- a stage must not require a tool it does not invoke -------------------
# `--url-history` shelled out to `waybackurls` once. It now queries the
# Wayback CDX API over HTTP and runs no subprocess at all, but the
# dependency mapping outlived the migration: on any machine without that
# binary on PATH, `--url-history` was refused *before Gate 1* for a tool
# the stage never invokes. The operator's own box had it installed, so the
# false block only ever hit someone else.
import shutil

from sh4q.dependencies import (
    OPTIONAL_DEPENDENCIES,
    missing_dependencies,
    required_dependencies,
)

assert "waybackurls" not in {d.name for d in OPTIONAL_DEPENDENCIES}, (
    "waybackurls is not a dependency any more; listing it makes `doctor` lie "
    "and blocks a stage that does not use it"
)
assert required_dependencies(url_history=True) == [], (
    "url-history requires no external executable"
)

_real_which = shutil.which
try:
    # Nothing on PATH at all: url-history must still be runnable.
    shutil.which = lambda name: None
    assert missing_dependencies(url_history=True) == [], (
        "url-history must never be blocked for a missing executable"
    )
    # The genuine dependencies must still be gated, or this fix has removed
    # the protection instead of correcting it.
    blocked = {d.name for d in missing_dependencies(subfinder=True, katana=True)}
    assert blocked == {"subfinder", "katana"}, blocked
finally:
    shutil.which = _real_which

print("phantom dependency test passed")
