#!/usr/bin/env python3
"""SQLite snapshot and replay loader for the pentx asset graph."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import quote

from asset_graph import GRAPH_SCHEMA_VERSION, AssetGraph
from graph_events import (
    GENESIS_PREV_HASH,
    GraphEvent,
    GraphEventLog,
    GraphIntegrityError,
    GraphReadOnlyError,
    GraphSecretError,
    GraphValidationError,
    GraphWriteError,
    canonical_json,
    compute_checksum,
    ensure_no_secrets,
    require_text,
    thaw_json,
    utc_now,
    validate_json_value,
)


SNAPSHOT_SCHEMA_VERSION = 1
DEFAULT_SNAPSHOT_FILENAME = "graph-snapshot.sqlite3"
_SNAPSHOT_META_KEYS = frozenset(
    {
        "schema_version",
        "mission_id",
        "graph_version",
        "last_event_hash",
        "policy_version",
        "checksum_sha256",
    }
)
_SNAPSHOT_NODE_COLUMNS = ("id", "type", "version", "invalidated", "payload")
_SNAPSHOT_EDGE_COLUMNS = (
    "id",
    "type",
    "dimension",
    "from_id",
    "to_id",
    "version",
    "invalidated",
    "payload",
)


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_file(path: Path) -> None:
    fd = os.open(path, os.O_RDWR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _meta_text(value: Any) -> str:
    return canonical_json(value).decode("utf-8")


def _parse_meta_value(raw: Any) -> Any:
    if not isinstance(raw, str):
        raise GraphIntegrityError("snapshot metadata is invalid")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GraphIntegrityError("snapshot metadata is invalid") from exc


def _valid_checksum(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    digest = value[len("sha256:") :]
    return len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest)


class GraphLoader:
    """Coordinates durable event append, snapshot caching, and deterministic replay."""

    def __init__(
        self,
        events_path: Any,
        snapshot_path: Any = None,
        *,
        mission_id: str,
        actor: str = "graph",
        log: Optional[GraphEventLog] = None,
    ):
        self.mission_id = require_text(
            mission_id, "mission_id", max_length=256
        )
        self.events_path = Path(events_path)
        self.snapshot_path = (
            Path(snapshot_path)
            if snapshot_path is not None
            else self.events_path.parent / DEFAULT_SNAPSHOT_FILENAME
        )
        self.log = log or GraphEventLog(
            self.events_path, mission_id=self.mission_id, actor=actor
        )
        if self.log.mission_id != self.mission_id:
            raise GraphValidationError("event log mission does not match loader")
        self.graph = AssetGraph(mission_id=self.mission_id)
        self.events: List[Dict[str, Any]] = []
        self.loaded = False
        self.truncated_tail = False
        self.snapshot_status = "not_loaded"
        self.snapshot_fallback = False
        self.snapshot_error = ""
        self.snapshot_loaded_version = 0

    def _full_replay(self, events: List[Dict[str, Any]]) -> AssetGraph:
        graph = AssetGraph(mission_id=self.mission_id)
        for event in events:
            try:
                graph.apply(event)
            except GraphIntegrityError as exc:
                graph.mark_read_only(str(exc))
                raise
            except GraphValidationError as exc:
                error = GraphIntegrityError(
                    f"graph event replay rejected: {exc}"
                )
                graph.mark_read_only(str(error))
                raise error from exc
        return graph

    def _apply_delta(
        self,
        graph: AssetGraph,
        events: List[Dict[str, Any]],
        snapshot_version: int,
    ) -> None:
        for event in events[snapshot_version:]:
            graph.apply(event)

    def _validate_snapshot_anchors(
        self, snapshot: Mapping[str, Any], events: List[Dict[str, Any]]
    ) -> None:
        if snapshot.get("mission_id") != self.mission_id:
            raise GraphIntegrityError("snapshot belongs to another mission")
        version = snapshot.get("graph_version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 0:
            raise GraphIntegrityError("snapshot graph_version is invalid")
        if version > len(events):
            raise GraphIntegrityError("snapshot is ahead of the event log")
        if version == 0:
            if snapshot.get("last_event_hash") != GENESIS_PREV_HASH:
                raise GraphIntegrityError("snapshot genesis anchor is invalid")
            return
        event = events[version - 1]
        if event.get("hash") != snapshot.get("last_event_hash"):
            raise GraphIntegrityError("snapshot last_event_hash is not anchored")

    def _read_snapshot(self) -> Dict[str, Any]:
        path = self.snapshot_path
        if not path.exists() or not path.is_file():
            raise GraphIntegrityError("snapshot is missing")
        uri = f"file:{quote(str(path.resolve()))}?mode=ro"
        connection: Optional[sqlite3.Connection] = None
        try:
            connection = sqlite3.connect(uri, uri=True)
            connection.execute("PRAGMA query_only = ON")
            meta_rows = connection.execute(
                "SELECT key, value FROM meta"
            ).fetchall()
            node_rows = connection.execute(
                "SELECT id, type, version, invalidated, payload "
                "FROM nodes ORDER BY id"
            ).fetchall()
            edge_rows = connection.execute(
                "SELECT id, type, dimension, from_id, to_id, version, "
                "invalidated, payload FROM edges ORDER BY id"
            ).fetchall()
        except sqlite3.Error as exc:
            raise GraphIntegrityError("snapshot database is invalid") from exc
        finally:
            if connection is not None:
                connection.close()
        meta: Dict[str, Any] = {}
        for key, raw_value in meta_rows:
            if not isinstance(key, str) or key in meta:
                raise GraphIntegrityError("snapshot metadata is invalid")
            meta[key] = _parse_meta_value(raw_value)
        if set(meta) != _SNAPSHOT_META_KEYS:
            raise GraphIntegrityError(
                "snapshot metadata has missing or unknown fields"
            )
        schema_version = meta.get("schema_version")
        if (
            isinstance(schema_version, bool)
            or schema_version != SNAPSHOT_SCHEMA_VERSION
            or schema_version != GRAPH_SCHEMA_VERSION
        ):
            raise GraphIntegrityError("unsupported graph snapshot schema version")
        mission_id = meta.get("mission_id")
        if not isinstance(mission_id, str) or not mission_id:
            raise GraphIntegrityError("snapshot mission metadata is invalid")
        graph_version = meta.get("graph_version")
        if (
            isinstance(graph_version, bool)
            or not isinstance(graph_version, int)
            or graph_version < 0
        ):
            raise GraphIntegrityError("snapshot graph_version metadata is invalid")
        last_event_hash = meta.get("last_event_hash")
        if not isinstance(last_event_hash, str) or not last_event_hash:
            raise GraphIntegrityError("snapshot last_event_hash metadata is invalid")
        policy_version = meta.get("policy_version")
        if not isinstance(policy_version, str):
            raise GraphIntegrityError("snapshot policy_version metadata is invalid")
        checksum = meta.get("checksum_sha256")
        if not _valid_checksum(checksum):
            raise GraphIntegrityError("snapshot checksum metadata is invalid")
        nodes: List[Dict[str, Any]] = []
        node_payloads: List[str] = []
        for row in node_rows:
            if len(row) != len(_SNAPSHOT_NODE_COLUMNS):
                raise GraphIntegrityError("snapshot node row is invalid")
            row_id, row_type, row_version, row_invalidated, payload = row
            if (
                not isinstance(row_id, str)
                or not isinstance(row_type, str)
                or isinstance(row_version, bool)
                or not isinstance(row_version, int)
                or row_invalidated not in (0, 1)
                or not isinstance(payload, str)
            ):
                raise GraphIntegrityError("snapshot node row is invalid")
            node = self._decode_row_payload(payload, row_id, "node")
            if (
                node.get("type") != row_type
                or node.get("version") != row_version
                or node.get("invalidated") is not bool(row_invalidated)
            ):
                raise GraphIntegrityError("snapshot node row disagrees with payload")
            nodes.append(node)
            node_payloads.append(payload)
        edges: List[Dict[str, Any]] = []
        edge_payloads: List[str] = []
        for row in edge_rows:
            if len(row) != len(_SNAPSHOT_EDGE_COLUMNS):
                raise GraphIntegrityError("snapshot edge row is invalid")
            (
                row_id,
                row_type,
                row_dimension,
                row_from_id,
                row_to_id,
                row_version,
                row_invalidated,
                payload,
            ) = row
            if (
                not isinstance(row_id, str)
                or not isinstance(row_type, str)
                or not isinstance(row_dimension, str)
                or not isinstance(row_from_id, str)
                or not isinstance(row_to_id, str)
                or isinstance(row_version, bool)
                or not isinstance(row_version, int)
                or row_invalidated not in (0, 1)
                or not isinstance(payload, str)
            ):
                raise GraphIntegrityError("snapshot edge row is invalid")
            edge = self._decode_row_payload(payload, row_id, "edge")
            if (
                edge.get("type") != row_type
                or edge.get("dimension") != row_dimension
                or edge.get("from") != row_from_id
                or edge.get("to") != row_to_id
                or edge.get("version") != row_version
                or edge.get("invalidated") is not bool(row_invalidated)
            ):
                raise GraphIntegrityError("snapshot edge row disagrees with payload")
            edges.append(edge)
            edge_payloads.append(payload)
        state: Dict[str, Any] = {
            "schema_version": GRAPH_SCHEMA_VERSION,
            "mission_id": mission_id,
            "graph_version": graph_version,
            "last_event_hash": last_event_hash,
            "policy_version": policy_version,
            "nodes": nodes,
            "edges": edges,
        }
        try:
            raw_checksum = self._raw_checksum(
                meta, node_payloads, edge_payloads
            )
            if not hmac.compare_digest(str(checksum), raw_checksum):
                expected_checksum = compute_checksum(state, max_items=None)
                if not hmac.compare_digest(str(checksum), expected_checksum):
                    raise GraphIntegrityError("snapshot checksum mismatch")
        except GraphIntegrityError:
            raise
        except (GraphValidationError, GraphSecretError) as exc:
            raise GraphIntegrityError(f"snapshot validation failed: {exc}") from exc
        return state

    @staticmethod
    def _raw_checksum(
        meta: Mapping[str, Any],
        node_payloads: List[str],
        edge_payloads: List[str],
    ) -> str:
        parts = [
            b'{"edges":[',
            b",".join(payload.encode("utf-8") for payload in edge_payloads),
            b'],"graph_version":',
            canonical_json(meta.get("graph_version")),
            b',"last_event_hash":',
            canonical_json(meta.get("last_event_hash")),
            b',"mission_id":',
            canonical_json(meta.get("mission_id")),
            b',"nodes":[',
            b",".join(payload.encode("utf-8") for payload in node_payloads),
            b'],"policy_version":',
            canonical_json(meta.get("policy_version")),
            b',"schema_version":',
            canonical_json(GRAPH_SCHEMA_VERSION),
            b"}",
        ]
        digest = hashlib.sha256(b"".join(parts)).hexdigest()
        return f"sha256:{digest}"

    @staticmethod
    def _decode_row_payload(
        raw: str, expected_id: str, kind: str
    ) -> Dict[str, Any]:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise GraphIntegrityError(
                f"snapshot {kind} payload is not valid JSON"
            ) from exc
        if type(payload) is not dict:
            raise GraphIntegrityError(f"snapshot {kind} payload must be an object")
        if payload.get("id") != expected_id:
            raise GraphIntegrityError(f"snapshot {kind} payload id mismatch")
        return payload

    def load(self) -> AssetGraph:
        self.snapshot_error = ""
        self.snapshot_fallback = False
        self.snapshot_status = "not_loaded"
        self.snapshot_loaded_version = 0
        try:
            events = self.log.replay()
        except GraphIntegrityError as exc:
            failed_graph = AssetGraph(mission_id=self.mission_id)
            failed_graph.mark_read_only(str(exc))
            self.graph = failed_graph
            self.events = []
            self.loaded = False
            self.truncated_tail = False
            self.snapshot_status = "log_corrupt"
            raise
        self.events = events
        self.truncated_tail = bool(self.log.truncated_tail)
        graph: Optional[AssetGraph] = None
        if self.snapshot_path.exists():
            snapshot_state: Optional[Dict[str, Any]] = None
            try:
                snapshot_state = self._read_snapshot()
                self._validate_snapshot_anchors(snapshot_state, events)
                candidate = AssetGraph.from_snapshot(snapshot_state)
                snapshot_version = int(snapshot_state["graph_version"])
                self._apply_delta(candidate, events, snapshot_version)
                graph = candidate
                self.snapshot_status = "valid"
                self.snapshot_loaded_version = snapshot_version
            except (
                GraphIntegrityError,
                GraphValidationError,
                GraphSecretError,
                OSError,
                sqlite3.Error,
            ) as exc:
                self.snapshot_status = "fallback"
                self.snapshot_fallback = True
                self.snapshot_error = str(exc)
                self.snapshot_loaded_version = 0
                graph = None
        else:
            self.snapshot_status = "missing"
        if graph is None:
            try:
                graph = self._full_replay(events)
            except (GraphIntegrityError, GraphValidationError) as exc:
                error = (
                    exc
                    if isinstance(exc, GraphIntegrityError)
                    else GraphIntegrityError(f"graph replay failed: {exc}")
                )
                graph = AssetGraph(mission_id=self.mission_id)
                graph.mark_read_only(str(error))
                self.graph = graph
                self.events = []
                self.loaded = False
                raise error from exc
        if self.truncated_tail:
            graph.mark_read_only(
                "event log has a truncated tail; explicit repair is required"
            )
        self.graph = graph
        self.loaded = True
        return graph

    def append_event(
        self,
        event_type: str,
        payload: Mapping[str, Any],
        *,
        actor: Optional[str] = None,
        event_id: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not self.loaded:
            self.load()
        if self.graph.read_only:
            reason = self.graph.read_only_reason or "graph is read-only"
            if "Integrity-Error" not in reason:
                reason = f"Integrity-Error: {reason}"
            raise GraphReadOnlyError(reason)
        next_version = self.graph.graph_version + 1
        event = self.log.build_event(
            event_type,
            payload,
            next_version,
            actor=actor,
            event_id=event_id,
            timestamp=timestamp,
        )
        self.graph.validate_event(event)
        appended = self.log.append_event(event)
        try:
            self.graph.apply(appended)
        except Exception as exc:
            error = GraphIntegrityError(
                f"graph update failed after durable append: {exc}"
            )
            self.graph.mark_read_only(str(error))
            self.events.append(copy.deepcopy(appended))
            raise error from exc
        self.events.append(copy.deepcopy(appended))
        return copy.deepcopy(appended)

    def repair_truncated_tail(self) -> int:
        try:
            removed = self.log.repair_truncated_tail()
        except GraphIntegrityError as exc:
            self.graph.mark_read_only(str(exc))
            raise
        self.load()
        return removed

    def export(self, path: Optional[Any] = None) -> Dict[str, Any]:
        if not self.loaded:
            self.load()
        if path is None:
            return {
                "snapshot": self.graph.export_snapshot(),
                "graph_version": int(self.graph.graph_version),
            }
        return self.graph.write_export(path)

    def write_snapshot(self) -> Dict[str, Any]:
        if not self.loaded:
            self.load()
        if self.graph.read_only:
            reason = self.graph.read_only_reason or "graph is read-only"
            if "Integrity-Error" not in reason:
                reason = f"Integrity-Error: {reason}"
            raise GraphReadOnlyError(reason)
        state = self.graph.to_dict()
        try:
            checksum = compute_checksum(state, max_items=None)
        except GraphValidationError as exc:
            raise GraphWriteError(f"graph cannot be snapshotted: {exc}") from exc
        meta: Dict[str, Any] = {
            "schema_version": SNAPSHOT_SCHEMA_VERSION,
            "mission_id": state["mission_id"],
            "graph_version": state["graph_version"],
            "last_event_hash": state["last_event_hash"],
            "policy_version": state["policy_version"],
            "checksum_sha256": checksum,
        }
        parent = self.snapshot_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{self.snapshot_path.name}.",
            suffix=".tmp",
            dir=str(parent),
        )
        os.close(fd)
        temp_path: Optional[Path] = Path(temp_name)
        connection: Optional[sqlite3.Connection] = None
        try:
            connection = sqlite3.connect(str(temp_path))
            connection.execute("PRAGMA journal_mode = DELETE")
            connection.execute("PRAGMA synchronous = FULL")
            with connection:
                connection.execute(
                    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE nodes ("
                    "id TEXT PRIMARY KEY, "
                    "type TEXT NOT NULL, "
                    "version INTEGER NOT NULL, "
                    "invalidated INTEGER NOT NULL, "
                    "payload TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE edges ("
                    "id TEXT PRIMARY KEY, "
                    "type TEXT NOT NULL, "
                    "dimension TEXT NOT NULL, "
                    "from_id TEXT NOT NULL, "
                    "to_id TEXT NOT NULL, "
                    "version INTEGER NOT NULL, "
                    "invalidated INTEGER NOT NULL, "
                    "payload TEXT NOT NULL)"
                )
                connection.executemany(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    [(key, _meta_text(value)) for key, value in meta.items()],
                )
                connection.executemany(
                    "INSERT INTO nodes "
                    "(id, type, version, invalidated, payload) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        (
                            node["id"],
                            node["type"],
                            int(node["version"]),
                            1 if node["invalidated"] else 0,
                            _meta_text(node),
                        )
                        for node in state["nodes"]
                    ],
                )
                connection.executemany(
                    "INSERT INTO edges "
                    "(id, type, dimension, from_id, to_id, version, "
                    "invalidated, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            edge["id"],
                            edge["type"],
                            edge["dimension"],
                            edge["from"],
                            edge["to"],
                            int(edge["version"]),
                            1 if edge["invalidated"] else 0,
                            _meta_text(edge),
                        )
                        for edge in state["edges"]
                    ],
                )
            connection.close()
            connection = None
            assert temp_path is not None
            os.chmod(temp_path, 0o600)
            _fsync_file(temp_path)
            os.replace(str(temp_path), str(self.snapshot_path))
            temp_path = None
            os.chmod(self.snapshot_path, 0o600)
            _fsync_directory(parent)
        except (OSError, sqlite3.Error, GraphValidationError, GraphSecretError) as exc:
            if connection is not None:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass
            if temp_path is not None:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            raise GraphWriteError(f"failed to write graph snapshot: {exc}") from exc
        return {
            "path": str(self.snapshot_path),
            "schema_version": SNAPSHOT_SCHEMA_VERSION,
            "mission_id": state["mission_id"],
            "graph_version": state["graph_version"],
            "last_event_hash": state["last_event_hash"],
            "policy_version": state["policy_version"],
            "checksum_sha256": checksum,
            "written_at": utc_now(),
        }
