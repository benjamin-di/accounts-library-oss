"""Document acquisition channel taxonomy: the single source for channel sets.

``documents.channel`` and ``ingest_runs.channel`` record how a statement was acquired. Every
check that groups channels (manual vs automated feed, statement runner, catalog-routable runner
delivery) reads one of the sets below instead of spelling the members out again.
"""

from __future__ import annotations

from collections.abc import Iterable

# Statement-fetch runners reached through a bridge (laptop Chrome, Android device). Their
# deliveries arrive over ``/internal/ingest`` and are recorded under the runner's name.
BRIDGE_CHANNELS: frozenset[str] = frozenset({"laptop", "android"})

# Secondary channels that fetch real statements (statement-fetch runners). An automated feed paired with one
# of these is a hybrid: the feed proves freshness, but only statements (or clean checks) close a period.
STATEMENT_RUNNER_CHANNELS: frozenset[str] = frozenset({"vnc"}) | BRIDGE_CHANNELS

# Channels a person drives (portal runners, uploads, pushes). Everything else is an automated feed.
MANUAL_CHANNELS: frozenset[str] = STATEMENT_RUNNER_CHANNELS | frozenset({"archive_import", "upload", "push", "manual", ""})

# Documents a bridge job may have delivered: legacy ``push`` rows plus first-class runner channels.
BRIDGE_DELIVERY_CHANNELS: frozenset[str] = frozenset({"push"}) | BRIDGE_CHANNELS

# Runner deliveries whose destination account comes from catalog routing, not the request.
RUNNER_DELIVERY_CHANNELS: frozenset[str] = BRIDGE_DELIVERY_CHANNELS | frozenset({"vnc", "statement-fetch"})

# Values that never name an account's primary (feed) channel.
NON_PRIMARY_CHANNELS: frozenset[str] = RUNNER_DELIVERY_CHANNELS | frozenset({"archive_import", "upload", "portal"})


def sql_in_list(values: Iterable[str]) -> str:
    """Render a constant channel set as a deterministic SQL ``IN (...)`` body.

    Only for the constant sets in this module, whose members are known-safe literals.
    """
    return ", ".join(f"'{v}'" for v in sorted(values))


MANUAL_CHANNELS_SQL = sql_in_list(MANUAL_CHANNELS)
STATEMENT_RUNNER_CHANNELS_SQL = sql_in_list(STATEMENT_RUNNER_CHANNELS)
RUNNER_DELIVERY_CHANNELS_SQL = sql_in_list(RUNNER_DELIVERY_CHANNELS)
