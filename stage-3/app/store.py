"""Durable state: an append-only log, snapshots, and the lock that orders them.

A mutation is applied to memory, appended to the log and fsync'd before its
response is sent, all while the write lock is held, so no reader can observe a
change that a kill would take back. Reads take the lock shared, so they run
concurrently with each other.

The log is compacted into a snapshot every `COMPACT_AFTER` records. A snapshot
names the log generation it belongs to, so a kill between writing the snapshot and
starting the next log cannot replay a record twice.
"""
from __future__ import annotations

import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path

from .state import State, key_text, parse_key

SNAPSHOT = "snapshot.json"
COMPACT_AFTER = 2000


class RWLock:
    """Many readers or one writer, with writers preferred so a write cannot starve."""

    def __init__(self):
        self._condition = threading.Condition()
        self._readers = 0
        self._writing = False
        self._waiting = 0

    @contextmanager
    def read(self):
        with self._condition:
            while self._writing or self._waiting:
                self._condition.wait()
            self._readers += 1
        try:
            yield
        finally:
            with self._condition:
                self._readers -= 1
                if not self._readers:
                    self._condition.notify_all()

    @contextmanager
    def write(self):
        with self._condition:
            self._waiting += 1
            while self._writing or self._readers:
                self._condition.wait()
            self._waiting -= 1
            self._writing = True
        try:
            yield
        finally:
            with self._condition:
                self._writing = False
                self._condition.notify_all()


class Store:
    """The state, its log, and its snapshots."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.lock = RWLock()
        self.state = State()
        self.generation = 0
        self.records = 0
        self._log = None
        self._load()

    # ---- startup -------------------------------------------------------------------------

    def _log_path(self, generation: int) -> Path:
        return self.folder / f"log.{generation}"

    def _load(self) -> None:
        """Restore the snapshot, then replay the log records it does not hold."""
        snapshot = self.folder / SNAPSHOT
        if snapshot.exists():
            document = json.loads(snapshot.read_text(encoding="utf-8"))
            self.generation = int(document["generation"])
            self.state.from_document({"format": document["format"],
                                      "version": document["version"],
                                      "payload": document["payload"],
                                      "digest": document["digest"]})
        path = self._log_path(self.generation)
        if path.exists():
            with path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if line:
                        self.records += 1
                        self._replay(json.loads(line))
        self._log = path.open("a", encoding="utf-8")

    def _replay(self, record: dict) -> None:
        """Apply one logged record to the state."""
        state = self.state
        op = record.get("op")
        if op == "token":
            state.apply_token(record["caller"], record["token"], record["day"])
        elif op == "release":
            state.apply_release(parse_key(record["package"]), record["version"], record["day"],
                                record.get("requires", []))
        elif op == "yank":
            state.apply_yank(parse_key(record["package"]), record["version"], record["day"])
        elif op == "freeze":
            state.apply_freeze(record["deployment_id"], record["start"], record["until"],
                               record["day"])
        elif op == "advisory":
            state.apply_advisory(record["advisory"], record["day"])
        elif op == "exploited":
            state.apply_exploited(record["advisory_id"], record["day"])
        elif op == "scan":
            state.apply_scan(record["deployment_id"], record["day"],
                             {parse_key(key): version
                              for key, version in record["packages"].items()})
        elif op == "change":
            state.apply_change(record["deployment_id"], record["day"],
                               record["criticality"], record["windows"])
        elif op == "plan":
            state.apply_plan(record["day"], record["slots"], record["upgrades"])
        elif op == "idem":
            state.apply_idem(record["caller"], record["key"], record["entry"])
        else:
            raise ValueError(f"unknown log record {op!r}")

    # ---- writing -------------------------------------------------------------------------

    def commit(self, records: list[dict]) -> None:
        """Append records and fsync them. The caller holds the write lock."""
        text = "".join(json.dumps(one, separators=(",", ":"), ensure_ascii=False) + "\n"
                       for one in records)
        self._log.write(text)
        self._log.flush()
        os.fsync(self._log.fileno())
        self.records += len(records)
        if self.records >= COMPACT_AFTER:
            self._snapshot(self.generation + 1)

    def replace(self, state: State) -> None:
        """Install `state` durably, discarding the log. The caller holds the write lock."""
        self.state = state
        self._snapshot(self.generation + 1)

    def _snapshot(self, generation: int) -> None:
        """Write the state as a snapshot of `generation`, then start that generation's log."""
        document = self.state.to_document()
        body = {"generation": generation, "format": document["format"],
                "version": document["version"], "payload": document["payload"],
                "digest": document["digest"]}
        temporary = self.folder / "snapshot.tmp"
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(body, handle, separators=(",", ":"), ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.folder / SNAPSHOT)
        self._sync_folder()
        previous = self.generation
        self.generation = generation
        self._log.close()
        self._log = self._log_path(generation).open("a", encoding="utf-8")
        self.records = 0
        if previous != generation:
            try:
                self._log_path(previous).unlink()
            except FileNotFoundError:
                pass

    def _sync_folder(self) -> None:
        """Make the rename itself durable."""
        handle = os.open(self.folder, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)
