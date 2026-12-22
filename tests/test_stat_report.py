"""Offline tests for pre-scan stage disclosure and dry-run planning.

No network requests are made. Tool availability is whatever happens to be
on PATH in the test environment; assertions about missing tools use an
empty PATH so tools are deterministically absent.
"""

import os
from pathlib import Path

from sh4q.application.stat_report import (
    plan_scan,
    resolve_stage_flags,
    render_dry_run,
    render_missing_tools,
    render_scan_plan,
    render_stage_table,
    StagePlan,
)
from sh4q.config.schema import Sh4qConfig
from sh4q.scope import ScopeDecision, ScopeStatus


def _narrowed_config() -> Sh4qConfig:
    """A config that narrows every bound the plan discloses.

    Modelled on the NASA VDP scope file: a gentler rate, a smaller budget,
    and enrichment bounds moved in both directions, so a plan echoing the
    schema defaults cannot pass by coincidence.
    """
    return Sh4qConfig(**{
        "scope": {
            "targets": ["nasa.gov", "globe.gov"],
            "excluded": ["internal.nasa.gov"],
            "ports": [80, 443],
            "allow_private_addresses": False,
        },
        "rate_limit": {"requests_per_second": 1.0, "max_concurrent": 2, "budget": 600},
        "timeout": {"dns_seconds": 5.0, "http_seconds": 15.0},
        "enrichment": {
            "max_names_resolved": 3000,
            "max_hosts_probed": 300,
            "max_historical_urls": 4000,
        },
        "adapters": {"httpx": {"max_endpoints": 150, "timeout_seconds": 120.0}},
    })


def test_plan_scan_default_stages():
    """A plain scan runs the three native stages with no external tools."""
    plan = plan_scan(target="example.com")
    assert plan.target == "example.com"
    assert plan.dry_run is False
    assert plan.missing_tools == ()
    names = [s.name for s in plan.stages]
    assert "dns" in names
    assert "http" in names
    assert "ct" in names
    # All native stages report tool_on_path True (no tool required).
    for s in plan.stages:
        if s.required_tool is None:
            assert s.tool_on_path is True


def test_plan_scan_with_sub_flag():
    """--sub adds subfinder + discovered-dns + discovered-http."""
    plan = plan_scan(target="example.com", sub=True)
    names = [s.name for s in plan.stages]
    assert "subfinder" in names
    assert "discovered-dns" in names
    assert "discovered-http" in names
    subfinder = next(s for s in plan.stages if s.name == "subfinder")
    assert subfinder.required_tool == "subfinder"
    assert subfinder.risk_level == "external-controlled"
    assert subfinder.passive is False


def test_plan_scan_with_resolve_flag():
    """resolve stage adds discovered-dns + discovered-http but not subfinder."""
    plan = plan_scan(target="example.com", resolve=True)
    names = [s.name for s in plan.stages]
    assert "discovered-dns" in names
    assert "discovered-http" in names
    assert "subfinder" not in names


def test_url_history_plan_reports_native_risk_and_disclosure():
    plan = plan_scan(target="example.com", url_history=True)
    history = next(stage for stage in plan.stages if stage.name == "url-history")
    assert history.passive is True
    assert history.required_tool is None
    by_service = {item.service: item for item in plan.planned_disclosures}
    assert by_service["web.archive.org"].fidelity == "observed"
    assert "system resolver" in by_service  # default DNS runs on every scan


def test_plan_scan_web_profile():
    """--profile web implies resolve + js + js-bundles."""
    plan = plan_scan(target="example.com", profile="web")
    names = [s.name for s in plan.stages]
    assert "discovered-dns" in names
    assert "javascript-extraction" in names
    assert "javascript-bundles" in names
    assert "subfinder" not in names


def test_plan_scan_full_profile():
    """--profile full implies subfinder + httpx + url-history + web stages."""
    plan = plan_scan(target="example.com", profile="full")
    names = [s.name for s in plan.stages]
    assert "subfinder" in names
    assert "httpx-fingerprint" in names
    assert "url-history" in names
    assert "discovered-dns" in names
    assert "javascript-extraction" in names


def test_plan_scan_template_stages():
    """Template stages resolve to their internal plugin stages."""
    plan = plan_scan(target="example.com", sub=True, httpx=True, vhosts=True)
    names = [s.name for s in plan.stages]
    assert "subfinder" in names
    assert "httpx-fingerprint" in names
    assert "vhost-discovery" in names
    assert "discovered-dns" in names  # sub expands to it


def test_missing_tools_with_empty_path():
    """With PATH emptied, external tools are reported as missing."""
    old_path = os.environ.get("PATH")
    os.environ["PATH"] = ""
    try:
        plan = plan_scan(target="example.com", sub=True, httpx=True)
        assert "subfinder" in plan.missing_tools
        assert "httpx" in plan.missing_tools
    finally:
        if old_path is not None:
            os.environ["PATH"] = old_path
        else:
            os.environ.pop("PATH", None)


def test_missing_tools_empty_when_all_present():
    """If all required tools are on PATH, missing_tools is empty."""
    plan = plan_scan(target="example.com")  # native stages only
    assert plan.missing_tools == ()


def test_resolve_stage_flags_template_precedence():
    """Template stages set flags even when explicit flags differ."""
    flags = resolve_stage_flags(
        template_stages=("sub", "httpx"),
        sub=False,
        httpx=False,
    )
    assert flags["sub"] is True
    assert flags["httpx"] is True


def test_resolve_stage_flags_web_profile():
    flags = resolve_stage_flags(profile="web")
    assert flags["resolve"] is True
    assert flags["js"] is True
    assert flags["js_bundles"] is True
    assert flags["sub"] is False


def test_resolve_stage_flags_full_profile():
    flags = resolve_stage_flags(profile="full")
    assert flags["sub"] is True
    assert flags["httpx"] is True
    assert flags["url_history"] is True
    assert flags["resolve"] is True
    assert flags["js"] is True


def test_render_stage_table_headers():
    plans = (
        StagePlan("dns", "passive", None, True, "5s timeout", True),
        StagePlan("subfinder", "external-controlled", "subfinder", False, "enum", False),
    )
    output = render_stage_table(plans)
    assert "STAGE" in output
    assert "RISK" in output
    assert "TOOL" in output
    assert "PATH" in output
    assert "BOUND" in output
    assert "dns" in output
    assert "subfinder" in output
    assert "MISSING" in output  # subfinder tool not on path


def test_render_stage_table_passive_vs_active():
    plans = (
        StagePlan("dns", "passive", None, True, "b", True),
        StagePlan("http", "active-low", None, True, "b", False),
    )
    output = render_stage_table(plans)
    dns_line = [l for l in output.splitlines() if "dns" in l][0]
    http_line = [l for l in output.splitlines() if "http" in l][0]
    assert "passive" in dns_line
    assert "active-low" in http_line


def test_render_missing_tools():
    output = render_missing_tools(("subfinder", "katana"))
    assert "Scan cannot start" in output
    assert "subfinder" in output
    assert "katana" in output
    assert "Install:" in output


def test_render_missing_tools_empty():
    assert render_missing_tools(()) == ""


def test_render_dry_run_allow():
    from sh4q.scope import ScopeDecision, ScopeStatus
    decision = ScopeDecision(ScopeStatus.ALLOW, "authorized")
    plan = plan_scan(target="example.com", dry_run=True)
    output = render_dry_run(plan, decision)
    assert "SH4Q DRY RUN" in output
    assert "ALLOW" in output
    assert "example.com" in output
    assert "No network requests were made" in output


def test_render_dry_run_deny():
    decision = ScopeDecision(ScopeStatus.DENY, "target is not in the allowed target list")
    plan = plan_scan(target="evil.example", dry_run=True)
    output = render_dry_run(plan, decision)
    assert "DENY" in output
    assert "Dry run aborted" in output
    assert "No network requests were made" not in output


def test_render_scan_plan_includes_budget():
    plan = plan_scan(target="example.com")
    output = render_scan_plan(plan)
    assert "Request budget" in output
    assert "1000" in output


def test_plan_scan_request_budget():
    plan = plan_scan(target="example.com")
    assert plan.request_budget == 1000


def test_plan_budget_follows_config():
    """The disclosed budget is the config's, not the schema default.

    The dry run printed 1000 requests at 2 req/s while the run it was
    planning was limited to 600 at 1 req/s, because plan_scan never received
    the config. The number an operator reads before a federal engagement has
    to be the number that will be enforced.
    """
    plan = plan_scan(target="nasa.gov", config=_narrowed_config())
    assert plan.request_budget == 600
    assert "600" in render_scan_plan(plan)
    assert "1000" not in render_scan_plan(plan)


def test_plan_bounds_follow_config():
    """Every per-stage bound is read from the effective config."""
    plan = plan_scan(
        target="nasa.gov",
        profile="full",
        config=_narrowed_config(),
    )
    bounds = {stage.name: stage.bound for stage in plan.stages}
    assert "3000" in bounds["discovered-dns"]
    assert "300 hosts" in bounds["discovered-http"]
    assert "1 req/s" in bounds["discovered-http"]
    assert "150" in bounds["httpx-fingerprint"]
    assert "4000" in bounds["url-history"]
    assert "15.0s" in bounds["http"]
    # The schema defaults must not survive anywhere in the table.
    table = render_stage_table(plan.stages)
    for default in ("500 ", "200 hosts", "2 req/s", "5000"):
        assert default not in table, default


def test_dry_run_scope_reports_config_perimeter():
    """The scope section shows the authorised perimeter, not a fixed string."""
    decision = ScopeDecision(ScopeStatus.ALLOW, "authorized")
    plan = plan_scan(
        target="nasa.gov",
        config=_narrowed_config(),
        config_path="config/nasa-vdp-scope.yaml",
        dry_run=True,
    )
    output = render_dry_run(plan, decision)
    assert "nasa.gov, globe.gov" in output
    assert "internal.nasa.gov" in output
    assert "config/nasa-vdp-scope.yaml" in output
    assert "denied" in output
    assert "default narrow scope" not in output


def test_dry_run_scope_labels_the_default():
    """Without a config file the scope is still named as the default."""
    decision = ScopeDecision(ScopeStatus.ALLOW, "authorized")
    plan = plan_scan(target="example.com", dry_run=True)
    output = render_dry_run(plan, decision)
    assert "default narrow scope" in output


if __name__ == "__main__":
    import sys

    tests = [
        test_plan_scan_default_stages,
        test_plan_scan_with_sub_flag,
        test_plan_scan_with_resolve_flag,
        test_url_history_plan_reports_native_risk_and_disclosure,
        test_plan_scan_web_profile,
        test_plan_scan_full_profile,
        test_plan_scan_template_stages,
        test_missing_tools_with_empty_path,
        test_missing_tools_empty_when_all_present,
        test_resolve_stage_flags_template_precedence,
        test_resolve_stage_flags_web_profile,
        test_resolve_stage_flags_full_profile,
        test_render_stage_table_headers,
        test_render_stage_table_passive_vs_active,
        test_render_missing_tools,
        test_render_missing_tools_empty,
        test_render_dry_run_allow,
        test_render_dry_run_deny,
        test_render_scan_plan_includes_budget,
        test_plan_scan_request_budget,
        test_plan_budget_follows_config,
        test_plan_bounds_follow_config,
        test_dry_run_scope_reports_config_perimeter,
        test_dry_run_scope_labels_the_default,
    ]
    failed = 0
    for test in tests:
        try:
            test()
            print(f"PASS  {test.__name__}")
        except Exception as error:  # noqa: BLE001
            failed += 1
            print(f"FAIL  {test.__name__}: {error}")
    print()
    if failed:
        print(f"{failed} test(s) failed")
        sys.exit(1)
    print(f"stat report test passed ({len(tests)} checks)")
