"""Optional Profile B Neo4j Community Edition Adapter with Strict Cypher Parameterization."""

import os
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.logging import get_logger, sanitize_exception_message, sanitize_log_text
from app.graph.ingestion import EDGE_TYPES, NODE_TYPES
from app.models.graph import GraphEntity, GraphRelationship

logger = get_logger("bankshield.neo4j")

ALLOWED_LABELS = set(NODE_TYPES)
ALLOWED_RELS = set(EDGE_TYPES)
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def sanitize_cypher_identifier(value: str, allowed_set: set[str]) -> str:
    """Strict allowlist guard for Neo4j labels/relationship types (prevents Cypher injection)."""
    if value not in allowed_set:
        raise ValueError(f"Disallowed Neo4j label or relationship type: {value}")
    return value


class Neo4jCommunityAdapter:
    """Adapter for optional Neo4j Community Edition over Bolt (no Enterprise plugins required)."""

    def __init__(
        self,
        uri: str | None = None,
        username: str | None = None,
        password: str | None = None,
        verify_tls: bool = True,
    ) -> None:
        self.uri = (uri or os.getenv("NEO4J_URI", "")).strip()
        self.username = (username or os.getenv("NEO4J_USERNAME", "neo4j")).strip()
        self.password = password or os.getenv("NEO4J_PASSWORD", "")
        self.verify_tls = verify_tls

    @property
    def is_configured(self) -> bool:
        return bool(self.uri and self.password)

    def check_health(self) -> dict[str, Any]:
        if not self.is_configured:
            return {
                "configured": False,
                "status": "UNCONFIGURED",
                "mode": "Profile A (NetworkX Lightweight Fallback Active)",
                "message": "NEO4J_URI/NEO4J_PASSWORD not configured; running NetworkX locally.",
            }
        try:
            from neo4j import GraphDatabase

            driver = GraphDatabase.driver(self.uri, auth=(self.username, self.password))
            try:
                driver.verify_connectivity()
                with driver.session() as sess:
                    rec = sess.run("RETURN 1 AS ok").single()
                    ok_val = rec["ok"] if rec else 0
                return {
                    "configured": True,
                    "status": "HEALTHY" if ok_val == 1 else "DEGRADED",
                    "mode": "Profile B (Neo4j Community Edition)",
                    "uri": sanitize_log_text(self.uri, max_len=160),
                }
            finally:
                driver.close()
        except Exception as exc:
            logger.warning("neo4j_health_check_failed", error=sanitize_exception_message(exc))
            return {
                "configured": True,
                "status": "UNAVAILABLE",
                "mode": "Profile A Fallback (Neo4j Unreachable)",
                "error": f"Neo4j connection error ({type(exc).__name__}).",
            }

    def sync_batch_from_db(self, db: Session, *, limit: int = 5000) -> dict[str, Any]:
        """Push parameterized nodes and edges into Neo4j Community Edition using UNWIND."""
        if not self.is_configured:
            return {"synced": False, "status": "UNCONFIGURED"}

        from neo4j import GraphDatabase

        entities = db.execute(select(GraphEntity).limit(limit)).scalars().all()
        rels = db.execute(select(GraphRelationship).limit(limit * 2)).scalars().all()

        driver = GraphDatabase.driver(self.uri, auth=(self.username, self.password))
        try:
            with driver.session() as sess:
                # Community Edition uniqueness constraint per entity key
                sess.run(
                    "CREATE CONSTRAINT graph_entity_key_unique IF NOT EXISTS "
                    "FOR (n:BankShieldEntity) REQUIRE n.entity_key IS UNIQUE"
                )
                node_rows = [
                    {
                        "entity_key": e.entity_key,
                        "entity_type": sanitize_cypher_identifier(e.entity_type, ALLOWED_LABELS),
                        "external_id": e.external_id,
                        "label": e.label,
                        "risk_score": float(e.risk_score),
                    }
                    for e in entities
                ]
                sess.run(
                    "UNWIND $rows AS row "
                    "MERGE (n:BankShieldEntity {entity_key: row.entity_key}) "
                    "SET n.entity_type = row.entity_type, n.external_id = row.external_id, "
                    "n.label = row.label, n.risk_score = row.risk_score",
                    rows=node_rows,
                )

                ent_key_by_id = {e.id: e.entity_key for e in entities}
                edge_rows = [
                    {
                        "rel_key": r.rel_key,
                        "src": ent_key_by_id[r.source_entity_id],
                        "dst": ent_key_by_id[r.target_entity_id],
                        "rel_type": sanitize_cypher_identifier(r.rel_type, ALLOWED_RELS),
                        "amount_paise": int(r.total_amount_paise),
                        "txn_count": int(r.txn_count),
                    }
                    for r in rels
                    if r.source_entity_id in ent_key_by_id and r.target_entity_id in ent_key_by_id
                ]
                sess.run(
                    "UNWIND $rows AS row "
                    "MATCH (a:BankShieldEntity {entity_key: row.src}), "
                    "(b:BankShieldEntity {entity_key: row.dst}) "
                    "MERGE (a)-[r:LINKED {rel_key: row.rel_key}]->(b) "
                    "SET r.rel_type = row.rel_type, r.amount_paise = row.amount_paise, "
                    "r.txn_count = row.txn_count",
                    rows=edge_rows,
                )
            return {
                "synced": True,
                "status": "COMPLETED",
                "nodes_pushed": len(node_rows),
                "edges_pushed": len(edge_rows),
            }
        finally:
            driver.close()

    def query_bounded_neighbors(self, entity_key: str, *, limit: int = 50) -> list[dict[str, Any]]:
        """Execute a strictly parameterized, bounded 1-hop Cypher query."""
        if not self.is_configured:
            return []
        if limit < 1 or limit > 100:
            raise ValueError("Cypher neighborhood query limit must be 1..100.")
        if not _SAFE_IDENT_RE.match(entity_key.replace(":", "_")):
            raise ValueError("Invalid entity_key characters.")

        from neo4j import GraphDatabase

        driver = GraphDatabase.driver(self.uri, auth=(self.username, self.password))
        try:
            with driver.session() as sess:
                res = sess.run(
                    "MATCH (a:BankShieldEntity {entity_key: $ek})-[r:LINKED]-(b:BankShieldEntity) "
                    "RETURN b.entity_key AS neighbor_key, b.label AS label, "
                    "r.rel_type AS rel_type, r.amount_paise AS amount_paise LIMIT $lim",
                    ek=entity_key,
                    lim=limit,
                )
                return [dict(record) for record in res]
        finally:
            driver.close()
