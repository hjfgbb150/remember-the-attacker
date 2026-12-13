"""Pluggable context-layer adapter: Meko interface + local MOCK.

IMPORTANT / HONESTY NOTE
------------------------
This prototype is NOT connected to Meko. No Meko account, API key or MCP
endpoint was available while building it, so the default adapter is a local
SQLite-backed MOCK that implements the same four concepts Meko exposes as a
context layer:

    context_search  -> retrieve relevant prior context / signals
    memory          -> remember signals across sessions
    knowledge       -> curated fraud-pattern knowledge base
    traces          -> decision traces (explain every decision)

Every result carries ``provider`` / ``is_mock`` labels so a demo can never
silently pretend the mock is the real service. See MEKO_INTEGRATION.md for
the exact switch-over steps once Meko access is granted.
"""
from __future__ import annotations

import json
import os
import sqlite3
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class MekoNotConfigured(RuntimeError):
    """Raised when the real Meko adapter is selected without credentials."""


class ContextLayerAdapter(Protocol):
    """Interface every context backend (Meko or mock) must implement."""

    provider: str
    is_mock: bool

    def context_search(self, signal_keys: dict[str, str]) -> list[dict[str, Any]]:
        """Return prior signal records matching any of the given fingerprints."""
        ...

    def remember_memory(self, kind: str, fingerprint: str, event_id: str,
                        session_id: str, metadata: dict[str, Any]) -> dict[str, Any]:
        """Persist one shareable signal so future sessions can recall it."""
        ...

    def add_knowledge(self, topic: str, content: str) -> None:
        """Add a curated knowledge entry (e.g. a known fraud pattern)."""
        ...

    def search_knowledge(self, keywords: list[str]) -> list[dict[str, Any]]:
        """Search the knowledge base for entries matching any keyword."""
        ...

    def record_trace(self, trace: dict[str, Any]) -> str:
        """Persist a full decision trace; returns the trace id."""
        ...

    def get_traces(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return recent decision traces, newest first."""
        ...


_SEED_KNOWLEDGE = [
    ("authority_impersonation",
     "Attackers impersonate banks, tax offices or police and demand urgent "
     "payment to a 'safe account'. Legitimate institutions do not ask "
     "customers to move money to protect it."),
    ("payment_instruction",
     "Requests to pay by wire transfer, gift card or crypto are a classic "
     "fraud pattern because those rails are hard to reverse."),
    ("secrecy",
     "Instructing a victim not to tell family or bank staff is used to "
     "isolate the victim and prevent a second opinion."),
    ("credential_request",
     "One-time codes and passwords must never be shared; no legitimate "
     "support agent needs a customer's OTP."),
]


class LocalMockMekoAdapter:
    """MOCK context layer backed by a local SQLite file.

    Persists across processes/sessions (that is the point: the agent must
    remember the attacker between victims), but it is a local stand-in,
    clearly labelled MOCK in every result. It is not Meko.
    """

    provider = "MOCK_LOCAL_SQLITE"
    is_mock = True

    def __init__(self, db_path: str | Path = "fraud_memory.sqlite3"):
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_knowledge()

    # -- schema -----------------------------------------------------------
    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS signals (
                kind TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                sightings INTEGER NOT NULL DEFAULT 0,
                event_ids TEXT NOT NULL DEFAULT '[]',
                session_ids TEXT NOT NULL DEFAULT '[]',
                metadata TEXT NOT NULL DEFAULT '{}',
                PRIMARY KEY (kind, fingerprint)
            );
            CREATE TABLE IF NOT EXISTS knowledge (
                topic TEXT PRIMARY KEY,
                content TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS traces (
                trace_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                event_id TEXT,
                decision TEXT,
                score INTEGER,
                payload TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def _seed_knowledge(self) -> None:
        for topic, content in _SEED_KNOWLEDGE:
            self._conn.execute(
                "INSERT OR IGNORE INTO knowledge(topic, content) VALUES (?, ?)",
                (topic, content),
            )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # -- context_search ---------------------------------------------------
    def context_search(self, signal_keys: dict[str, str]) -> list[dict[str, Any]]:
        hits: list[dict[str, Any]] = []
        for kind, fingerprint in signal_keys.items():
            row = self._conn.execute(
                "SELECT * FROM signals WHERE kind = ? AND fingerprint = ?",
                (kind, fingerprint),
            ).fetchone()
            if row is not None:
                hits.append(self._signal_row_to_dict(row))
        return hits

    @staticmethod
    def _signal_row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "kind": row["kind"],
            "fingerprint": row["fingerprint"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "sightings": row["sightings"],
            "event_ids": json.loads(row["event_ids"]),
            "session_ids": json.loads(row["session_ids"]),
            "metadata": json.loads(row["metadata"]),
            "provider": LocalMockMekoAdapter.provider,
            "is_mock": True,
        }

    # -- memory -----------------------------------------------------------
    def remember_memory(self, kind: str, fingerprint: str, event_id: str,
                        session_id: str, metadata: dict[str, Any]) -> dict[str, Any]:
        now = _now()
        row = self._conn.execute(
            "SELECT * FROM signals WHERE kind = ? AND fingerprint = ?",
            (kind, fingerprint),
        ).fetchone()
        if row is None:
            self._conn.execute(
                "INSERT INTO signals(kind, fingerprint, first_seen, last_seen,"
                " sightings, event_ids, session_ids, metadata)"
                " VALUES (?, ?, ?, ?, 1, ?, ?, ?)",
                (kind, fingerprint, now, now,
                 json.dumps([event_id]), json.dumps([session_id]),
                 json.dumps(metadata)),
            )
        else:
            event_ids = json.loads(row["event_ids"])
            session_ids = json.loads(row["session_ids"])
            if event_id not in event_ids:
                event_ids.append(event_id)
            if session_id not in session_ids:
                session_ids.append(session_id)
            self._conn.execute(
                "UPDATE signals SET last_seen = ?, sightings = sightings + 1,"
                " event_ids = ?, session_ids = ? WHERE kind = ? AND fingerprint = ?",
                (now, json.dumps(event_ids), json.dumps(session_ids), kind, fingerprint),
            )
        self._conn.commit()
        return self.context_search({kind: fingerprint})[0]

    # -- knowledge --------------------------------------------------------
    def add_knowledge(self, topic: str, content: str) -> None:
        self._conn.execute(
            "INSERT INTO knowledge(topic, content) VALUES (?, ?)"
            " ON CONFLICT(topic) DO UPDATE SET content = excluded.content",
            (topic, content),
        )
        self._conn.commit()

    def search_knowledge(self, keywords: list[str]) -> list[dict[str, Any]]:
        results = []
        for keyword in keywords:
            row = self._conn.execute(
                "SELECT topic, content FROM knowledge WHERE topic = ?", (keyword,)
            ).fetchone()
            if row is not None:
                results.append({
                    "topic": row["topic"], "content": row["content"],
                    "provider": self.provider, "is_mock": True,
                })
        return results

    # -- traces -----------------------------------------------------------
    def record_trace(self, trace: dict[str, Any]) -> str:
        self._conn.execute(
            "INSERT OR REPLACE INTO traces(trace_id, created_at, event_id,"
            " decision, score, payload) VALUES (?, ?, ?, ?, ?, ?)",
            (trace["trace_id"], trace.get("created_at", _now()),
             trace.get("event_id"), trace.get("decision"),
             trace.get("score"), json.dumps(trace)),
        )
        self._conn.commit()
        return trace["trace_id"]

    def get_traces(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT payload FROM traces ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [json.loads(r["payload"]) for r in rows]


class RealMekoAdapter:
    """Adapter for the real Meko context layer (MCP / REST).

    Deliberately refuses to run until real credentials are configured via
    environment variables, so it can never silently fall back to fake data:

        MEKO_API_URL   e.g. https://<your-meko-endpoint>   (from Meko access)
        MEKO_API_KEY   secret key issued by Meko
        MEKO_PROJECT   project / namespace id (optional)

    The HTTP calls below follow the documented concepts (context search,
    memory, knowledge, traces) as REST resources. Endpoint paths and payload
    shapes MUST be confirmed against the official Meko documentation issued
    with your access grant before first use; adjust ``_request`` paths in
    one place. See MEKO_INTEGRATION.md. This class has not been tested
    against the live Meko service.
    """

    provider = "MEKO"
    is_mock = False

    def __init__(self, api_url: str | None = None, api_key: str | None = None,
                 project: str | None = None):
        self.api_url = (api_url or os.environ.get("MEKO_API_URL", "")).rstrip("/")
        self.api_key = api_key or os.environ.get("MEKO_API_KEY", "")
        self.project = project or os.environ.get("MEKO_PROJECT", "")
        if not self.api_url or not self.api_key:
            raise MekoNotConfigured(
                "Real Meko adapter selected but MEKO_API_URL / MEKO_API_KEY "
                "are not set. Apply for Meko access first (see "
                "MEKO_INTEGRATION.md), or use the labelled local MOCK adapter."
            )

    def _request(self, method: str, path: str, payload: dict | None = None) -> Any:
        body = json.dumps(payload or {}).encode()
        request = urllib.request.Request(
            f"{self.api_url}{path}", data=body if method != "GET" else None,
            method=method,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                **({"X-Meko-Project": self.project} if self.project else {}),
            },
        )
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            return json.loads(response.read().decode() or "{}")

    def context_search(self, signal_keys: dict[str, str]) -> list[dict[str, Any]]:
        result = self._request("POST", "/v1/context/search",
                               {"signal_keys": signal_keys})
        return result.get("hits", [])

    def remember_memory(self, kind: str, fingerprint: str, event_id: str,
                        session_id: str, metadata: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/memory", {
            "kind": kind, "fingerprint": fingerprint, "event_id": event_id,
            "session_id": session_id, "metadata": metadata,
        })

    def add_knowledge(self, topic: str, content: str) -> None:
        self._request("POST", "/v1/knowledge", {"topic": topic, "content": content})

    def search_knowledge(self, keywords: list[str]) -> list[dict[str, Any]]:
        result = self._request("POST", "/v1/knowledge/search", {"keywords": keywords})
        return result.get("hits", [])

    def record_trace(self, trace: dict[str, Any]) -> str:
        result = self._request("POST", "/v1/traces", trace)
        return result.get("trace_id", trace["trace_id"])

    def get_traces(self, limit: int = 50) -> list[dict[str, Any]]:
        result = self._request("GET", f"/v1/traces?limit={limit}")
        return result.get("traces", [])


def build_adapter(db_path: str | Path = "fraud_memory.sqlite3") -> ContextLayerAdapter:
    """Select the adapter from the environment.

    FRAUD_CONTEXT_BACKEND=mock  (default) -> LocalMockMekoAdapter (labelled)
    FRAUD_CONTEXT_BACKEND=meko            -> RealMekoAdapter (needs credentials)
    """
    backend = os.environ.get("FRAUD_CONTEXT_BACKEND", "mock").lower()
    if backend == "meko":
        return RealMekoAdapter()
    if backend == "mock":
        return LocalMockMekoAdapter(db_path)
    raise ValueError(f"Unknown FRAUD_CONTEXT_BACKEND: {backend!r} (use 'mock' or 'meko')")
