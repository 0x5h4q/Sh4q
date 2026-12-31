import asyncio

from sh4q.config.schema import DEFAULT_CT_SOURCES, EnrichmentConfig

from .ct_connectors import (
    CTConnector,
    CTConnectorError,
    build_ct_connectors,
)
from .discovery import Discovery
from .interface import Plugin, PluginMetadata
from .name_selection import select_names
from sh4q.network import RequestLimiter
from sh4q.cli.branding import status_line


class CTPlugin(Plugin):
    metadata = PluginMetadata(
        name="ct",
        risk_level="passive",
        timeout=25.0,
    )

    def __init__(
        self,
        connectors: list[CTConnector] | None = None,
        limiter: RequestLimiter | None = None,
        config=None,
    ):
        # An explicit connector list wins (tests inject fakes); otherwise the
        # config decides which third parties this scan may contact, falling
        # back to the two that have always been default.
        if connectors is not None:
            self._connectors = connectors
        else:
            sources = (
                config.certificate_transparency.sources
                if config is not None
                else DEFAULT_CT_SOURCES
            )
            self._connectors = build_ct_connectors(sources, limiter=limiter)
        self._connector_timeout = 10.0
        self._successful_results: dict[tuple[str, str], set[str]] = {}
        self._terminal_results: dict[tuple[str, str], CTConnectorError] = {}
        self._max_names = self._emission_cap(config)

    @staticmethod
    def _emission_cap(config) -> int:
        """How many names this stage may emit into the durable event bus.

        Clamped to ``enrichment.max_names_resolved`` whatever the CT setting
        says, because a name that is emitted but never resolved costs a
        durable event and buys nothing. Every discovery still reaches
        evidence; the cap bounds how many of them are produced at all.
        """
        enrichment = (
            config.enrichment if config is not None else EnrichmentConfig()
        )
        consumable = enrichment.max_names_resolved
        requested = (
            config.certificate_transparency.max_names_emitted
            if config is not None
            else None
        )
        if requested is None:
            return consumable
        return min(requested, consumable)

    async def _try_connector(
        self,
        connector: CTConnector,
        target: str,
    ):
        try:
            hostnames = await connector.fetch_hostnames(
                target,
                self._connector_timeout,
            )
            return connector.name, set(hostnames), None

        except CTConnectorError as e:
            return connector.name, e.partial_hostnames, e

    async def execute(
        self,
        target: str,
    ) -> list[Discovery]:
        results = []
        pending = []
        for connector in self._connectors:
            cached = self._successful_results.get((target, connector.name))
            if cached is not None:
                results.append((connector.name, set(cached), None, True))
                continue
            terminal = self._terminal_results.get((target, connector.name))
            if terminal is not None:
                results.append((connector.name, terminal.partial_hostnames, terminal, True))
            else:
                pending.append(connector)

        tasks = [
            asyncio.create_task(self._try_connector(connector, target))
            for connector in pending
        ]
        try:
            attempted = await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            # The successful-result cache only helps on a retry; it cannot help
            # if a provider's names never leave execute(). When one provider
            # holds the stage past its deadline, keep whatever the others
            # already returned.
            for task in tasks:
                if not task.done():
                    task.cancel()
            settled = await asyncio.gather(*tasks, return_exceptions=True)
            attempted = [item for item in settled if isinstance(item, tuple)]
            # Nothing survived, so there is nothing to preserve: let the
            # cancellation through rather than reporting an empty success.
            if not any(hostnames for _, hostnames, _ in attempted) and not results:
                raise
        for source_name, hostnames, error in attempted:
            if error is None:
                self._successful_results[(target, source_name)] = set(hostnames)
            elif not error.retryable:
                # Any non-retryable error is final, not just a rate limit.
                # Caching only rate limits meant a stage retry driven by one
                # provider re-queried another that had already refused: a
                # crt.name "invalid apex" HTTP 400 was asked three times on a
                # real scan. retryable=False has to mean it.
                self._terminal_results[(target, source_name)] = error
            results.append((source_name, hostnames, error, False))

        order = {connector.name: index for index, connector in enumerate(self._connectors)}
        results.sort(key=lambda result: order[result[0]])

        all_hostnames: set[str] = set()
        errors: list[tuple[str, CTConnectorError]] = []

        for source_name, hostnames, error, _ in results:
            all_hostnames.update(hostnames)

            if error is not None:
                errors.append((source_name, error))

        # Every provider is listed on every attempt, including the ones whose
        # result was carried over rather than re-fetched. Skipping those made a
        # retry read as total collapse: on a real target crt.sh timed out three
        # times while certspotter's 184 names sat preserved and unmentioned, so
        # attempts 2 and 3 printed only "crt.sh degraded  0 names retained".
        # A provider table with no providers under it claims the stage ran and
        # found nothing, which is a different statement from not running.
        if not results:
            return []

        print("CT providers:")
        for source_name, hostnames, error, cached in results:
            suffix = " (preserved)" if cached else ""
            if error is None:
                print(f"  {source_name:<14} success      {len(hostnames)} names{suffix}")
            elif error.rate_limited:
                print(
                    f"  {source_name:<14} rate-limited "
                    f"{len(hostnames)} names retained; {str(error)}{suffix}"
                )
            elif hostnames:
                print(
                    f"  {source_name:<14} partial      "
                    f"{len(hostnames)} names; {str(error)}{suffix}"
                )
            else:
                print(
                    f"  {source_name:<14} degraded     "
                    f"0 names retained; {str(error)}{suffix}"
                )

        discoveries: list[Discovery] = []

        for source_name, hostnames, error, cached in results:
            if error is None:
                status = "success"
            elif error.rate_limited:
                status = "partial_rate_limited" if hostnames else "rate_limited"
            elif hostnames:
                status = "partial"
            else:
                status = "degraded"

            discoveries.append(
                Discovery(
                    kind="ct_provider_status",
                    data={
                        "domain": target,
                        "source": source_name,
                        "status": status,
                        "names": len(hostnames),
                        "error": str(error) if error is not None else None,
                        "retryable": error.retryable if error is not None else False,
                        "rate_limited": error.rate_limited if error is not None else False,
                        "retry_after": error.retry_after if error is not None else None,
                        "preserved": cached,
                    },
                )
            )

        # One durable event per name, so the name count is the stage's cost.
        # Select within the bound rather than emitting everything found: the
        # providers between them returned ~131,000 names for one federal apex
        # against a 3,000-name resolution bound, and draining the difference
        # took hours of SQLite writes for names nothing would ever resolve.
        # Provider agreement is the selection's first tier, so a name two
        # providers saw outranks one only a single provider reported.
        by_name = {
            hostname: {
                source_name
                for source_name, hostnames, _, _ in results
                if hostname in hostnames
            }
            for hostname in all_hostnames
        }
        selected = select_names(by_name, self._max_names)
        for hostname in selected:
            discoveries.append(
                Discovery(
                    kind="subdomain_found",
                    data={
                        "domain": target,
                        "hostname": hostname,
                        "source": ",".join(sorted(by_name[hostname])),
                    },
                )
            )

        if len(selected) < len(all_hostnames):
            print(status_line(
                f"CT emitted {len(selected)} of {len(all_hostnames)} name(s), "
                f"capped at {self._max_names}; the rest were not retained",
                "error",
            ))
            discoveries.append(
                Discovery(
                    kind="ct_truncated",
                    data={
                        "domain": target,
                        "emitted": len(selected),
                        "found": len(all_hostnames),
                        "not_emitted": len(all_hostnames) - len(selected),
                        "cap": self._max_names,
                        "capped": True,
                    },
                )
            )

        if all_hostnames:
            return discoveries

        if errors:
            rate_limit_errors = [
                (source_name, error)
                for source_name, error in errors
                if error.rate_limited
            ]

            if rate_limit_errors:
                discoveries.append(
                    Discovery(
                        kind="ct_rate_limited",
                        data={
                            "domain": target,
                            "source": ",".join(
                                source_name
                                for source_name, _ in rate_limit_errors
                            ),
                            "error": "; ".join(
                                str(error)
                                for _, error in rate_limit_errors
                            ),
                            "retryable": False,
                            "retry_after": max(
                                (
                                    error.retry_after
                                    for _, error in rate_limit_errors
                                    if error.retry_after is not None
                                ),
                                default=None,
                            ),
                        },
                    )
                )
                return discoveries

            discoveries.append(
                Discovery(
                    kind="ct_error",
                    data={
                        "domain": target,
                        "source": ",".join(
                            source_name
                            for source_name, _ in errors
                        ),
                        "error": "; ".join(
                            str(error)
                            for _, error in errors
                        ),
                        "retryable": any(
                            error.retryable
                            for _, error in errors
                        ),
                    },
                )
            )
            return discoveries

        return []
