#!/usr/bin/env python3
"""Coordinator facade for checkpointed asset-graph compaction and migration."""

from __future__ import annotations

from typing import Any, Dict, Optional

from graph_events import GraphValidationError
from graph_loader import GraphLoader


class GraphCompactor:
    """Thin coordinator around a GraphLoader's durable compaction operations."""

    def __init__(self, loader: GraphLoader):
        if not isinstance(loader, GraphLoader):
            raise GraphValidationError("loader must be a GraphLoader")
        self.loader = loader

    @property
    def mission_id(self) -> str:
        return self.loader.mission_id

    def compact(
        self, *, force: bool = True, reason: str = "explicit"
    ) -> Dict[str, Any]:
        return self.loader.compact(force=force, reason=reason)

    def maybe_compact(self, *, reason: str = "threshold") -> Dict[str, Any]:
        return self.loader.maybe_compact(reason=reason)

    def migrate_snapshot_v1_to_v2(
        self,
        *,
        backup_path: Any = None,
        actor: str = "snapshot-migration",
    ) -> Dict[str, Any]:
        return self.loader.migrate_snapshot_v1_to_v2(
            backup_path=backup_path, actor=actor
        )

    def latest_checkpoint(self) -> Optional[Dict[str, Any]]:
        return self.loader.log.latest_checkpoint()

    def checkpoints(self) -> list[Dict[str, Any]]:
        return self.loader.log.checkpoints()


def compact_graph(
    loader: GraphLoader,
    *,
    force: bool = True,
    reason: str = "explicit",
) -> Dict[str, Any]:
    return GraphCompactor(loader).compact(force=force, reason=reason)
