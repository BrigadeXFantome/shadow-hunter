#!/usr/bin/env python3
"""SQLite snapshot and replay loader for the pentx asset graph."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import quote

from asset_graph import GRAPH_SCHEMA_VERSION, AssetGraph
from graph_events import (
    GENESIS_PREV_HASH,
    GRAPH_CHECKPOINT_GENESIS_ID,
    GRAPH_COMPACTION_ACTION,
    GraphEvent,
    GraphEventLog,
    GraphIntegrityError,
    GraphReadOnlyError,
    GraphSecretError,
    GraphValidationError,
    GraphWriteError,
    canonical_json,
    compute_checkpoint_id,
    compute_checksum,
    ensure_no_secrets,
    ensure_private_directory,
    graph_archive_filename,
    require_text,
    thaw_json,
    utc_now,
    validate_json_value,
)
from storage_retention import (
    DEFAULT_STORAGE_RETENTION_CONFIG,
    RetentionAuditError,
    StorageRetentionConfig,
    StorageRetentionConfigError,
)


SNAPSHOT_SCHEMA_VERSION = 2
SNAPSHOT_V1_SCHEMA_VERSION = 1
DEFAULT_SNAPSHOT_FILENAME = "graph-snapshot.sqlite3"
SNAPSHOT_V1_BACKUP_SUFFIX = ".v1.bak"
_SNAPSHOT_V1_META_KEYS = frozenset(
    {
        "schema_version",
        "mission_id",
        "graph_version",
        "last_event_hash",
        "policy_version",
        "checksum_sha256",
    }
)
_SNAPSHOT_META_KEYS = frozenset(
    {
        "snapshot_schema_version",
        "graph_schema_version",
        "mission_id",
        "graph_version",
        "last_event_hash",
        "policy_version",
        "checkpoint_id",
        "checksum_sha256",
    }
)
_CHECKPOINT_ID_RE = re.compile(r"^(?:genesis|ckpt-[0-9a-f]{32})$")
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
        retention_config: Optional[StorageRetentionConfig] = None,
        retention_path: Any = None,
    ):
        self.mission_id = require_text(
            mission_id, "mission_id", max_length=256
        )
        if retention_config is None:
            retention_config = DEFAULT_STORAGE_RETENTION_CONFIG
        if not isinstance(retention_config, StorageRetentionConfig):
            raise GraphValidationError(
                "retention_config must be a StorageRetentionConfig"
            )
        self.retention_config = retention_config
        self.events_path = Path(events_path)
        self.snapshot_path = (
            Path(snapshot_path)
            if snapshot_path is not None
            else self.events_path.parent / DEFAULT_SNAPSHOT_FILENAME
        )
        self.log = log or GraphEventLog(
            self.events_path,
            mission_id=self.mission_id,
            actor=actor,
            retention_path=retention_path,
        )
        if self.log.mission_id != self.mission_id:
            raise GraphValidationError("event log mission does not match loader")
        self.retention_path = self.log.retention_path
        self.graph = AssetGraph(mission_id=self.mission_id)
        self.events: List[Dict[str, Any]] = []
        self.loaded = False
        self.truncated_tail = False
        self.snapshot_status = "not_loaded"
        self.snapshot_fallback = False
        self.snapshot_error = ""
        self.snapshot_loaded_version = 0
        self.snapshot_loaded_schema_version = 0
        self.last_compaction_result: Optional[Dict[str, Any]] = None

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

    def _read_snapshot_details(
        self, path: Optional[Path] = None
    ) -> tuple[Dict[str, Any], int, str, str]:
        snapshot_path = self.snapshot_path if path is None else Path(path)
        if not snapshot_path.exists() or not snapshot_path.is_file():
            raise GraphIntegrityError("snapshot is missing")
        uri = f"file:{quote(str(snapshot_path.resolve()))}?mode=ro"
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
        key_set = set(meta)
        if key_set == _SNAPSHOT_V1_META_KEYS:
            schema_version = meta.get("schema_version")
            if (
                isinstance(schema_version, bool)
                or schema_version != SNAPSHOT_V1_SCHEMA_VERSION
                or schema_version != GRAPH_SCHEMA_VERSION
            ):
                raise GraphIntegrityError(
                    "unsupported graph snapshot schema version"
                )
            snapshot_schema_version = SNAPSHOT_V1_SCHEMA_VERSION
            checkpoint_id = GRAPH_CHECKPOINT_GENESIS_ID
        elif key_set == _SNAPSHOT_META_KEYS:
            snapshot_version = meta.get("snapshot_schema_version")
            graph_version_schema = meta.get("graph_schema_version")
            if (
                isinstance(snapshot_version, bool)
                or snapshot_version != SNAPSHOT_SCHEMA_VERSION
                or isinstance(graph_version_schema, bool)
                or graph_version_schema != GRAPH_SCHEMA_VERSION
            ):
                raise GraphIntegrityError(
                    "unsupported graph snapshot schema version"
                )
            raw_checkpoint_id = meta.get("checkpoint_id")
            if (
                not isinstance(raw_checkpoint_id, str)
                or not _CHECKPOINT_ID_RE.fullmatch(raw_checkpoint_id)
            ):
                raise GraphIntegrityError("snapshot checkpoint metadata is invalid")
            checkpoint_id = raw_checkpoint_id
            snapshot_schema_version = SNAPSHOT_SCHEMA_VERSION
        else:
            raise GraphIntegrityError(
                "snapshot metadata has missing or unknown fields"
            )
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
        raw_checksum_meta = meta.get("checksum_sha256")
        if not isinstance(raw_checksum_meta, str) or not _valid_checksum(
            raw_checksum_meta
        ):
            raise GraphIntegrityError("snapshot checksum metadata is invalid")
        checksum = raw_checksum_meta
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
            if snapshot_schema_version == SNAPSHOT_V1_SCHEMA_VERSION:
                raw_checksum = self._raw_checksum(
                    meta, node_payloads, edge_payloads
                )
                if not hmac.compare_digest(str(checksum), raw_checksum):
                    expected_checksum = compute_checksum(
                        state, max_items=None
                    )
                    if not hmac.compare_digest(str(checksum), expected_checksum):
                        raise GraphIntegrityError("snapshot checksum mismatch")
            else:
                raw_checksum = self._raw_checksum_v2(
                    meta, node_payloads, edge_payloads
                )
                if not hmac.compare_digest(str(checksum), raw_checksum):
                    raise GraphIntegrityError("snapshot checksum mismatch")
        except GraphIntegrityError:
            raise
        except (GraphValidationError, GraphSecretError) as exc:
            raise GraphIntegrityError(f"snapshot validation failed: {exc}") from exc
        return state, snapshot_schema_version, checkpoint_id, checksum

    def _read_snapshot(self) -> Dict[str, Any]:
        state, _, _, _ = self._read_snapshot_details()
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
    def _raw_checksum_v2(
        meta: Mapping[str, Any],
        node_payloads: List[str],
        edge_payloads: List[str],
    ) -> str:
        parts = [
            b'{"checkpoint_id":',
            canonical_json(meta.get("checkpoint_id")),
            b',"edges":[',
            b",".join(payload.encode("utf-8") for payload in edge_payloads),
            b'],"graph_schema_version":',
            canonical_json(GRAPH_SCHEMA_VERSION),
            b',"graph_version":',
            canonical_json(meta.get("graph_version")),
            b',"last_event_hash":',
            canonical_json(meta.get("last_event_hash")),
            b',"mission_id":',
            canonical_json(meta.get("mission_id")),
            b',"nodes":[',
            b",".join(payload.encode("utf-8") for payload in node_payloads),
            b'],"policy_version":',
            canonical_json(meta.get("policy_version")),
            b',"snapshot_schema_version":',
            canonical_json(SNAPSHOT_SCHEMA_VERSION),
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

    def _validate_snapshot_checkpoint(
        self,
        snapshot: Mapping[str, Any],
        snapshot_schema_version: int,
        checkpoint_id: str,
        checksum: str,
        checkpoints: List[Dict[str, Any]],
    ) -> None:
        if snapshot_schema_version != SNAPSHOT_SCHEMA_VERSION:
            return
        if checkpoint_id == GRAPH_CHECKPOINT_GENESIS_ID:
            if checkpoints:
                raise GraphIntegrityError(
                    "snapshot checkpoint is not anchored to committed checkpoints"
                )
            return
        matches = [
            checkpoint
            for checkpoint in checkpoints
            if checkpoint.get("checkpoint_id") == checkpoint_id
        ]
        if not matches:
            raise GraphIntegrityError("snapshot checkpoint is not committed")
        checkpoint = matches[-1]
        snapshot_version = int(snapshot["graph_version"])
        checkpoint_version = int(checkpoint["graph_version"])
        if checkpoint_version > snapshot_version:
            raise GraphIntegrityError("snapshot checkpoint is ahead of snapshot")
        if checkpoint_version == snapshot_version:
            if snapshot.get("last_event_hash") != checkpoint["last_event_hash"]:
                raise GraphIntegrityError("snapshot checkpoint anchor mismatch")
            try:
                base_checksum = compute_checksum(snapshot, max_items=None)
            except (GraphValidationError, GraphSecretError) as exc:
                raise GraphIntegrityError(
                    f"snapshot validation failed: {exc}"
                ) from exc
            if not hmac.compare_digest(
                base_checksum, str(checkpoint["snapshot_state_checksum"])
            ):
                raise GraphIntegrityError(
                    "snapshot checkpoint state checksum mismatch"
                )
            if not hmac.compare_digest(
                checksum, str(checkpoint["snapshot_checksum"])
            ):
                raise GraphIntegrityError("snapshot checkpoint checksum mismatch")

    def load(self) -> AssetGraph:
        self.snapshot_error = ""
        self.snapshot_fallback = False
        self.snapshot_status = "not_loaded"
        self.snapshot_loaded_version = 0
        self.snapshot_loaded_schema_version = 0
        try:
            events = self.log.replay()
            checkpoints = self.log.checkpoints()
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
        if not events and not checkpoints:
            orphan_archive = False
            try:
                orphan_archive = any(
                    path.is_file()
                    for path in self.events_path.parent.glob(
                        f"{self.events_path.stem}.segment-ckpt-*.jsonl"
                    )
                )
            except OSError:
                orphan_archive = False
            if orphan_archive:
                error = GraphIntegrityError(
                    "retained graph archives exist without committed checkpoints"
                )
                graph = AssetGraph(mission_id=self.mission_id)
                graph.mark_read_only(str(error))
                self.graph = graph
                self.events = []
                self.loaded = False
                self.snapshot_status = "log_corrupt"
                raise error
        if not self.snapshot_path.exists() and checkpoints:
            error = GraphIntegrityError(
                "retained graph snapshot is missing after checkpoint"
            )
            graph = AssetGraph(mission_id=self.mission_id)
            graph.mark_read_only(str(error))
            self.graph = graph
            self.events = []
            self.loaded = False
            self.snapshot_status = "missing"
            raise error
        if self.snapshot_path.exists():
            snapshot_details: Optional[
                tuple[Dict[str, Any], int, str, str]
            ] = None
            try:
                snapshot_details = self._read_snapshot_details()
            except (
                GraphIntegrityError,
                GraphValidationError,
                GraphSecretError,
                OSError,
                sqlite3.Error,
            ) as exc:
                if not events and not checkpoints:
                    error = GraphIntegrityError(
                        "corrupt graph snapshot cannot fall back without "
                        f"event history: {exc}"
                    )
                    graph = AssetGraph(mission_id=self.mission_id)
                    graph.mark_read_only(str(error))
                    self.graph = graph
                    self.events = []
                    self.loaded = False
                    self.snapshot_status = "integrity_error"
                    self.snapshot_error = str(error)
                    raise error from exc
                self.snapshot_status = "fallback"
                self.snapshot_fallback = True
                self.snapshot_error = str(exc)
                self.snapshot_loaded_version = 0
                self.snapshot_loaded_schema_version = 0
                graph = None
            else:
                (
                    snapshot_state,
                    snapshot_schema_version,
                    checkpoint_id,
                    checksum,
                ) = snapshot_details
                checkpoint_error: Optional[GraphIntegrityError] = None
                try:
                    self._validate_snapshot_checkpoint(
                        snapshot_state,
                        snapshot_schema_version,
                        checkpoint_id,
                        checksum,
                        checkpoints,
                    )
                except GraphIntegrityError as exc:
                    checkpoint_error = exc
                if checkpoint_error is not None:
                    recoverable_pre_checkpoint = (
                        "snapshot checkpoint is not committed"
                        in str(checkpoint_error)
                        and snapshot_schema_version == SNAPSHOT_SCHEMA_VERSION
                        and checkpoint_id != GRAPH_CHECKPOINT_GENESIS_ID
                        and bool(events)
                        and int(snapshot_state["graph_version"]) <= len(events)
                    )
                    if not recoverable_pre_checkpoint:
                        error = checkpoint_error
                        graph = AssetGraph(mission_id=self.mission_id)
                        graph.mark_read_only(str(error))
                        self.graph = graph
                        self.events = []
                        self.loaded = False
                        self.snapshot_status = "integrity_error"
                        self.snapshot_error = str(error)
                        raise error
                    self.snapshot_status = "fallback"
                    self.snapshot_fallback = True
                    self.snapshot_error = str(checkpoint_error)
                    self.snapshot_loaded_version = 0
                    self.snapshot_loaded_schema_version = 0
                    graph = None
                else:
                    try:
                        self._validate_snapshot_anchors(
                            snapshot_state, events
                        )
                        candidate = AssetGraph.from_snapshot(snapshot_state)
                        snapshot_version = int(
                            snapshot_state["graph_version"]
                        )
                        self._apply_delta(candidate, events, snapshot_version)
                        graph = candidate
                        self.snapshot_status = "valid"
                        self.snapshot_loaded_version = snapshot_version
                        self.snapshot_loaded_schema_version = (
                            snapshot_schema_version
                        )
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
                        self.snapshot_loaded_schema_version = 0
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
        self._maybe_auto_compact()
        return copy.deepcopy(appended)

    def _write_archive_segment_unlocked(
        self, filename: str, data: bytes
    ) -> Path:
        archive_path = self.events_path.with_name(filename)
        if archive_path.exists():
            if not archive_path.is_file():
                raise GraphIntegrityError("graph archive path is not a file")
            try:
                existing = archive_path.read_bytes()
            except OSError as exc:
                raise GraphWriteError("failed to read existing graph archive") from exc
            if existing != data:
                raise GraphIntegrityError(
                    "immutable graph archive already exists with different content"
                )
            try:
                os.chmod(archive_path, 0o600)
            except OSError:
                pass
            return archive_path
        parent = self.events_path.parent
        temp_path: Optional[Path] = None
        try:
            ensure_private_directory(parent)
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{filename}.",
                suffix=".tmp",
                dir=str(parent),
            )
            temp_path = Path(temp_name)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, 0o600)
            os.replace(str(temp_path), str(archive_path))
            temp_path = None
            os.chmod(archive_path, 0o600)
            _fsync_directory(parent)
        except OSError as exc:
            if temp_path is not None:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            raise GraphWriteError("failed to write graph archive segment") from exc
        return archive_path

    def compact(
        self,
        *,
        force: bool = True,
        reason: str = "explicit",
    ) -> Dict[str, Any]:
        if not isinstance(force, bool):
            raise GraphValidationError("force must be a boolean")
        if not isinstance(reason, str) or not reason or len(reason) > 128:
            raise GraphValidationError("compaction reason is invalid")
        if not self.loaded:
            self.load()
        threshold = int(self.retention_config.graph_compact_threshold_bytes)
        if not force and threshold <= 0:
            return {
                "compacted": False,
                "reason": "disabled",
                "threshold_bytes": threshold,
            }
        with self.log._locked():
            loaded = self.log._load_locked()
            if loaded.truncated_tail:
                raise GraphReadOnlyError(
                    "Integrity-Error: event log has a truncated tail; "
                    "explicit repair is required"
                )
            try:
                active_size = self.events_path.stat().st_size
            except OSError:
                active_size = 0
            if not force and active_size < threshold:
                return {
                    "compacted": False,
                    "reason": "below_threshold",
                    "active_bytes": active_size,
                    "threshold_bytes": threshold,
                }
            events_to_archive = loaded.active_tail_events
            if not events_to_archive:
                if loaded.active_pre_switch:
                    self.log._write_active_atomic_unlocked(b"")
                    self.log._load_unlocked()
                    self.events = copy.deepcopy(loaded.events)
                    return {
                        "compacted": False,
                        "reason": "normalized_tail",
                        "tail_normalized": True,
                        "active_bytes": active_size,
                        "threshold_bytes": threshold,
                    }
                return {
                    "compacted": False,
                    "reason": "empty",
                    "active_bytes": active_size,
                    "threshold_bytes": threshold,
                }
            archive_bytes = b"".join(
                canonical_json(event) + b"\n" for event in events_to_archive
            )
            archive_digest = "sha256:" + hashlib.sha256(archive_bytes).hexdigest()
            graph = self._full_replay(loaded.events)
            if graph.read_only:
                raise GraphReadOnlyError(
                    graph.read_only_reason or "graph is read-only"
                )
            state = graph.to_dict()
            last_event = events_to_archive[-1]
            last_version = int(last_event["graph_version"])
            if int(state["graph_version"]) != last_version:
                raise GraphIntegrityError(
                    "compaction state does not match the event log"
                )
            if graph.last_event_hash != str(last_event["hash"]):
                raise GraphIntegrityError(
                    "compaction anchor does not match the event log"
                )
            previous_checkpoint = loaded.checkpoint
            if previous_checkpoint is None:
                previous_version = 0
                previous_checkpoint_id = GRAPH_CHECKPOINT_GENESIS_ID
                previous_sequence = 0
                anchor_prev_hash = GENESIS_PREV_HASH
            else:
                previous_version = int(previous_checkpoint["graph_version"])
                previous_checkpoint_id = str(
                    previous_checkpoint["checkpoint_id"]
                )
                previous_sequence = int(previous_checkpoint["sequence"])
                anchor_prev_hash = str(previous_checkpoint["last_event_hash"])
            first_version = int(events_to_archive[0]["graph_version"])
            if first_version != previous_version + 1:
                raise GraphIntegrityError(
                    "compaction archive range is not contiguous"
                )
            if str(events_to_archive[0]["prev_hash"]) != anchor_prev_hash:
                raise GraphIntegrityError(
                    "compaction archive does not anchor to the previous checkpoint"
                )
            try:
                snapshot_state_checksum = compute_checksum(
                    state, max_items=None
                )
            except (GraphValidationError, GraphSecretError) as exc:
                raise GraphWriteError(
                    f"graph cannot be compacted: {exc}"
                ) from exc
            archive_metadata: Dict[str, Any] = {
                "sha256": archive_digest,
                "bytes": len(archive_bytes),
                "event_count": len(events_to_archive),
                "first_graph_version": first_version,
                "last_graph_version": last_version,
                "anchor_prev_hash": anchor_prev_hash,
                "last_event_hash": str(last_event["hash"]),
            }
            checkpoint_core: Dict[str, Any] = {
                "sequence": previous_sequence + 1,
                "previous_checkpoint_id": previous_checkpoint_id,
                "mission_id": self.mission_id,
                "graph_version": last_version,
                "last_event_hash": str(last_event["hash"]),
                "graph_schema_version": GRAPH_SCHEMA_VERSION,
                "snapshot_schema_version": SNAPSHOT_SCHEMA_VERSION,
                "snapshot_state_checksum": snapshot_state_checksum,
                "snapshot_checksum": "",
                "archive": archive_metadata,
            }
            checkpoint_id = compute_checkpoint_id(checkpoint_core)
            archive_filename = graph_archive_filename(
                self.events_path, checkpoint_id
            )
            archive_with_filename = dict(archive_metadata)
            archive_with_filename["filename"] = archive_filename
            snapshot_checksum = self._snapshot_v2_checksum(state, checkpoint_id)
            checkpoint = {
                "checkpoint_id": checkpoint_id,
                "sequence": previous_sequence + 1,
                "previous_checkpoint_id": previous_checkpoint_id,
                "mission_id": self.mission_id,
                "graph_version": last_version,
                "last_event_hash": str(last_event["hash"]),
                "graph_schema_version": GRAPH_SCHEMA_VERSION,
                "snapshot_schema_version": SNAPSHOT_SCHEMA_VERSION,
                "snapshot_state_checksum": snapshot_state_checksum,
                "snapshot_checksum": snapshot_checksum,
                "archive": archive_with_filename,
            }
            if compute_checkpoint_id(checkpoint) != checkpoint_id:
                raise GraphIntegrityError("compaction checkpoint id mismatch")
            temp_snapshot, meta, prepared_checksum = self._prepare_snapshot_temp(
                state, checkpoint_id
            )
            if prepared_checksum != snapshot_checksum:
                try:
                    temp_snapshot.unlink()
                except OSError:
                    pass
                raise GraphWriteError("compaction snapshot checksum mismatch")
            self._replace_snapshot_temp(temp_snapshot)
            self._write_archive_segment_unlocked(
                archive_filename, archive_bytes
            )
            try:
                self.log.ledger.append(
                    GRAPH_COMPACTION_ACTION,
                    {
                        "checkpoint": checkpoint,
                        "trigger": "explicit" if force else "threshold",
                        "reason": reason,
                    },
                    actor=self.log.actor,
                )
            except RetentionAuditError as exc:
                raise GraphWriteError(
                    f"graph compaction audit failed: {exc}"
                ) from exc
            self.log._write_active_atomic_unlocked(b"")
            self.log._load_unlocked()
            self.graph = graph
            self.events = copy.deepcopy(loaded.events)
            result = {
                "compacted": True,
                "checkpoint_id": checkpoint_id,
                "previous_checkpoint_id": previous_checkpoint_id,
                "graph_version": last_version,
                "last_event_hash": str(last_event["hash"]),
                "archive_path": str(
                    self.events_path.with_name(archive_filename)
                ),
                "archive_sha256": archive_digest,
                "archive_bytes": len(archive_bytes),
                "event_count": len(events_to_archive),
                "snapshot_path": str(self.snapshot_path),
                "snapshot_checksum": snapshot_checksum,
                "trigger": "explicit" if force else "threshold",
                "reason": reason,
                "active_bytes_before": active_size,
            }
            self.last_compaction_result = result
            return result

    def maybe_compact(self, *, reason: str = "threshold") -> Dict[str, Any]:
        threshold = int(self.retention_config.graph_compact_threshold_bytes)
        if threshold <= 0:
            return {
                "compacted": False,
                "reason": "disabled",
                "threshold_bytes": threshold,
            }
        try:
            active_size = self.events_path.stat().st_size
        except OSError:
            active_size = 0
        if active_size < threshold:
            return {
                "compacted": False,
                "reason": "below_threshold",
                "active_bytes": active_size,
                "threshold_bytes": threshold,
            }
        return self.compact(force=False, reason=reason)

    def _maybe_auto_compact(self) -> None:
        threshold = int(self.retention_config.graph_compact_threshold_bytes)
        if threshold <= 0:
            return
        try:
            active_size = self.events_path.stat().st_size
        except OSError:
            return
        if active_size >= threshold:
            self.maybe_compact(reason="threshold")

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

    def _snapshot_v2_checksum(
        self, state: Mapping[str, Any], checkpoint_id: str
    ) -> str:
        payload = {
            "snapshot_schema_version": SNAPSHOT_SCHEMA_VERSION,
            "graph_schema_version": GRAPH_SCHEMA_VERSION,
            "mission_id": state["mission_id"],
            "graph_version": state["graph_version"],
            "last_event_hash": state["last_event_hash"],
            "policy_version": state["policy_version"],
            "checkpoint_id": checkpoint_id,
            "nodes": state["nodes"],
            "edges": state["edges"],
        }
        return compute_checksum(payload, max_items=None)

    def _prepare_snapshot_temp(
        self, state: Mapping[str, Any], checkpoint_id: str
    ) -> tuple[Path, Dict[str, Any], str]:
        try:
            checksum = self._snapshot_v2_checksum(state, checkpoint_id)
        except (GraphValidationError, GraphSecretError) as exc:
            raise GraphWriteError(f"graph cannot be snapshotted: {exc}") from exc
        meta: Dict[str, Any] = {
            "snapshot_schema_version": SNAPSHOT_SCHEMA_VERSION,
            "graph_schema_version": GRAPH_SCHEMA_VERSION,
            "mission_id": state["mission_id"],
            "graph_version": state["graph_version"],
            "last_event_hash": state["last_event_hash"],
            "policy_version": state["policy_version"],
            "checkpoint_id": checkpoint_id,
            "checksum_sha256": checksum,
        }
        parent = self.snapshot_path.parent
        temp_path: Optional[Path] = None
        connection: Optional[sqlite3.Connection] = None
        try:
            ensure_private_directory(parent)
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{self.snapshot_path.name}.",
                suffix=".tmp",
                dir=str(parent),
            )
            os.close(fd)
            temp_path = Path(temp_name)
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
            validated_state, schema_version, validated_checkpoint, validated_checksum = (
                self._read_snapshot_details(temp_path)
            )
            if (
                schema_version != SNAPSHOT_SCHEMA_VERSION
                or validated_checkpoint != checkpoint_id
                or validated_checksum != checksum
                or validated_state != dict(state)
            ):
                raise GraphIntegrityError("snapshot verification mismatch")
        except (
            OSError,
            sqlite3.Error,
            GraphValidationError,
            GraphSecretError,
            GraphIntegrityError,
        ) as exc:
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
        return temp_path, meta, checksum

    def _replace_snapshot_temp(self, temp_path: Path) -> None:
        parent = self.snapshot_path.parent
        try:
            os.replace(str(temp_path), str(self.snapshot_path))
            os.chmod(self.snapshot_path, 0o600)
            _fsync_directory(parent)
        except OSError as exc:
            try:
                temp_path.unlink()
            except OSError:
                pass
            raise GraphWriteError(f"failed to write graph snapshot: {exc}") from exc

    def _snapshot_result(
        self,
        meta: Mapping[str, Any],
        checksum: str,
    ) -> Dict[str, Any]:
        return {
            "path": str(self.snapshot_path),
            "schema_version": SNAPSHOT_SCHEMA_VERSION,
            "snapshot_schema_version": SNAPSHOT_SCHEMA_VERSION,
            "graph_schema_version": GRAPH_SCHEMA_VERSION,
            "mission_id": meta["mission_id"],
            "graph_version": meta["graph_version"],
            "last_event_hash": meta["last_event_hash"],
            "policy_version": meta["policy_version"],
            "checkpoint_id": meta["checkpoint_id"],
            "checksum_sha256": checksum,
            "written_at": utc_now(),
        }

    def _write_snapshot_state(
        self, state: Mapping[str, Any], checkpoint_id: str
    ) -> Dict[str, Any]:
        temp_path, meta, checksum = self._prepare_snapshot_temp(
            state, checkpoint_id
        )
        self._replace_snapshot_temp(temp_path)
        return self._snapshot_result(meta, checksum)

    def _write_v1_backup(self, backup_path: Path, data: bytes) -> bool:
        if backup_path.exists():
            try:
                existing = backup_path.read_bytes()
            except OSError as exc:
                raise GraphWriteError("snapshot v1 backup is unreadable") from exc
            if existing != data:
                raise GraphIntegrityError(
                    "snapshot v1 backup already exists with different content"
                )
            try:
                os.chmod(backup_path, 0o600)
            except OSError as exc:
                raise GraphWriteError(
                    "snapshot v1 backup permissions cannot be secured"
                ) from exc
            return False
        parent = backup_path.parent
        temp_path: Optional[Path] = None
        try:
            ensure_private_directory(parent)
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{backup_path.name}.",
                suffix=".tmp",
                dir=str(parent),
            )
            temp_path = Path(temp_name)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_path, 0o600)
            os.replace(str(temp_path), str(backup_path))
            temp_path = None
            os.chmod(backup_path, 0o600)
            _fsync_directory(parent)
        except OSError as exc:
            if temp_path is not None:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            raise GraphWriteError("failed to write snapshot v1 backup") from exc
        return True

    def migrate_snapshot_v1_to_v2(
        self,
        backup_path: Any = None,
        *,
        actor: str = "snapshot-migration",
    ) -> Dict[str, Any]:
        backup_target = (
            Path(backup_path)
            if backup_path is not None
            else Path(str(self.snapshot_path) + SNAPSHOT_V1_BACKUP_SUFFIX)
        )
        if backup_target.resolve(strict=False) == self.snapshot_path.resolve(
            strict=False
        ):
            raise GraphValidationError("snapshot backup path must differ from source")
        with self.log._locked():
            loaded = self.log._load_locked()
            if loaded.truncated_tail:
                raise GraphIntegrityError(
                    "event log has a truncated tail; explicit repair is required"
                )
            state, snapshot_schema_version, _, source_checksum = (
                self._read_snapshot_details()
            )
            if snapshot_schema_version != SNAPSHOT_V1_SCHEMA_VERSION:
                raise GraphValidationError("snapshot is not schema v1")
            self._validate_snapshot_anchors(state, loaded.events)
            try:
                AssetGraph.from_snapshot(state)
                source_base_checksum = compute_checksum(state, max_items=None)
            except (GraphValidationError, GraphSecretError) as exc:
                raise GraphIntegrityError(
                    f"snapshot validation failed: {exc}"
                ) from exc
            eligible_checkpoints = [
                checkpoint
                for checkpoint in loaded.checkpoints
                if int(checkpoint["graph_version"]) <= int(state["graph_version"])
            ]
            if loaded.checkpoints and not eligible_checkpoints:
                raise GraphIntegrityError(
                    "v1 snapshot predates committed graph compaction"
                )
            new_checkpoint_id = (
                str(eligible_checkpoints[-1]["checkpoint_id"])
                if eligible_checkpoints
                else GRAPH_CHECKPOINT_GENESIS_ID
            )
            try:
                source_bytes = self.snapshot_path.read_bytes()
            except OSError as exc:
                raise GraphIntegrityError("snapshot is unreadable") from exc
            backup_created = self._write_v1_backup(backup_target, source_bytes)
            backup_checksum = "sha256:" + hashlib.sha256(source_bytes).hexdigest()
            temp_path: Optional[Path] = None
            audit_committed = False
            try:
                temp_path, meta, destination_checksum = self._prepare_snapshot_temp(
                    state, new_checkpoint_id
                )
                details = {
                    "source_schema_version": SNAPSHOT_V1_SCHEMA_VERSION,
                    "destination_schema_version": SNAPSHOT_SCHEMA_VERSION,
                    "source_checksum": source_checksum,
                    "source_state_checksum": source_base_checksum,
                    "destination_checksum": destination_checksum,
                    "snapshot_filename": self.snapshot_path.name,
                    "backup_filename": backup_target.name,
                    "backup_checksum": backup_checksum,
                    "graph_version": int(state["graph_version"]),
                    "checkpoint_id": new_checkpoint_id,
                }
                try:
                    self.log.ledger.append(
                        "snapshot_migration", details, actor=actor
                    )
                except RetentionAuditError as exc:
                    raise GraphWriteError(
                        f"snapshot migration audit failed: {exc}"
                    ) from exc
                audit_committed = True
                self._replace_snapshot_temp(temp_path)
                temp_path = None
            except Exception:
                if temp_path is not None:
                    try:
                        temp_path.unlink()
                    except OSError:
                        pass
                if backup_created and not audit_committed:
                    try:
                        backup_target.unlink()
                    except OSError:
                        pass
                raise
            result = self._snapshot_result(meta, destination_checksum)
            result.update(
                {
                    "migrated": True,
                    "source_schema_version": SNAPSHOT_V1_SCHEMA_VERSION,
                    "destination_schema_version": SNAPSHOT_SCHEMA_VERSION,
                    "source_checksum": source_checksum,
                    "source_state_checksum": source_base_checksum,
                    "backup_path": str(backup_target),
                    "backup_checksum": backup_checksum,
                }
            )
            return result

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
            checkpoint = self.log.latest_checkpoint()
        except GraphIntegrityError:
            raise
        if checkpoint is None:
            checkpoint_id = GRAPH_CHECKPOINT_GENESIS_ID
        else:
            if int(checkpoint["graph_version"]) > int(state["graph_version"]):
                raise GraphWriteError("graph state is behind the event log checkpoint")
            checkpoint_id = str(checkpoint["checkpoint_id"])
        return self._write_snapshot_state(state, checkpoint_id)


def _snapshot_meta_mission(snapshot_path: Path) -> str:
    if not snapshot_path.exists() or not snapshot_path.is_file():
        raise GraphIntegrityError("snapshot is missing")
    uri = f"file:{quote(str(snapshot_path.resolve()))}?mode=ro"
    connection: Optional[sqlite3.Connection] = None
    try:
        connection = sqlite3.connect(uri, uri=True)
        row = connection.execute(
            "SELECT value FROM meta WHERE key = 'mission_id'"
        ).fetchone()
    except sqlite3.Error as exc:
        raise GraphIntegrityError("snapshot database is invalid") from exc
    finally:
        if connection is not None:
            connection.close()
    if row is None:
        raise GraphIntegrityError("snapshot mission metadata is invalid")
    try:
        mission_id = json.loads(row[0])
    except (TypeError, json.JSONDecodeError) as exc:
        raise GraphIntegrityError("snapshot mission metadata is invalid") from exc
    if not isinstance(mission_id, str) or not mission_id:
        raise GraphIntegrityError("snapshot mission metadata is invalid")
    return mission_id


def migrate_snapshot_v1_to_v2(
    snapshot_path: Any,
    events_path: Any = None,
    *,
    mission_id: str = "",
    backup_path: Any = None,
    retention_path: Any = None,
    actor: str = "snapshot-migration",
    retention_config: Optional[StorageRetentionConfig] = None,
) -> Dict[str, Any]:
    snapshot = Path(snapshot_path)
    events = (
        Path(events_path)
        if events_path is not None
        else snapshot.with_name("graph-events.jsonl")
    )
    selected_mission = mission_id or _snapshot_meta_mission(snapshot)
    loader = GraphLoader(
        events,
        snapshot,
        mission_id=selected_mission,
        actor=actor,
        retention_config=retention_config,
        retention_path=retention_path,
    )
    return loader.migrate_snapshot_v1_to_v2(
        backup_path=backup_path, actor=actor
    )
