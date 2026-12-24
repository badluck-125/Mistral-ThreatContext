"""Read-only tools: the agent's window into the ThreatContext database tier.

The application tier sends identifiers (cve_id, exploit_id, platform) and the
agent fetches what it needs through these tools. Every tool is SELECT-only:
writes to tab_ioc and tab_cve stay in the application tier, after the agent
has answered.

Connection settings come from the environment (same names as the
ThreatContext docker-compose stack):

- POSTGRES_HOST (default: database_tier, the compose service name)
- POSTGRES_PORT (default: 5432)
- POSTGRES_DB    (default: threatcontext_db)
- POSTGRES_USER  (default: threatcontext-user)
- POSTGRES_PASSWORD
- THREATCONTEXT_DB_DSN overrides everything as a full libpq DSN.

The tools are plain (blocking) functions: the SDK runs them in their own
thread, so a database call never blocks the event loop.
"""

from __future__ import annotations

import os
from datetime import date, datetime
from typing import Annotated, Any

from psycopg import connect as psycopg_connect
from psycopg.rows import dict_row
from pydantic import Field

from mistralai import agents

SAMPLE_CHUNK_CHARS = 8000
CATALOGUE_PAGE_SIZE = 100


def db_dsn() -> str:
    """libpq DSN built from the environment, or THREATCONTEXT_DB_DSN if set."""
    override = os.environ.get("THREATCONTEXT_DB_DSN")
    if override:
        return override
    return " ".join(
        (
            f"host={os.environ.get('POSTGRES_HOST', 'database_tier')}",
            f"port={os.environ.get('POSTGRES_PORT', '5432')}",
            f"dbname={os.environ.get('POSTGRES_DB', 'threatcontext_db')}",
            f"user={os.environ.get('POSTGRES_USER', 'threatcontext-user')}",
            f"password={os.environ.get('POSTGRES_PASSWORD', '')}",
        )
    )


def db_connect():
    """Open one connection to the database tier. Tests monkeypatch this."""
    return psycopg_connect(db_dsn(), row_factory=dict_row)


def _plain(row: dict[str, Any]) -> dict[str, Any]:
    """Make a row JSON-serializable (dates to ISO strings)."""
    return {
        key: value.isoformat() if isinstance(value, (date, datetime)) else value
        for key, value in row.items()
    }


@agents.tool
def get_cve(
    cve_id: Annotated[str, Field(description="CVE identifier, such as 'CVE-2024-1234'.")],
) -> dict[str, Any]:
    """Get the database rows describing one CVE: linked exploit_id, ioc_id, platform, source and dates.

    A CVE is stored as one row per linked IoC, so several rows sharing the same
    cve_id are normal.
    """
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, cve_id, exploit_id, ioc_id, platform, cve_source, date_added, date_modified
            FROM tab_cve
            WHERE cve_id = %s
            ORDER BY id
            """,
            (cve_id,),
        )
        rows = [_plain(row) for row in cur.fetchall()]
    if not rows:
        raise agents.ToolError(
            "No CVE " + cve_id + " in the database. Check the identifier; CVEs are written like CVE-2024-1234."
        )
    return {"cve_id": cve_id, "rows": rows}


@agents.tool
def get_exploit(
    exploit_id: Annotated[int, Field(description="Exploit identifier, from the request or from get_cve.")],
) -> dict[str, Any]:
    """Get one exploit: its type and its code (exploit_content), ready to analyze."""
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT exploit_id, exploit_type, exploit_content, exploit_source, date_added, date_modified
            FROM tab_exploit
            WHERE exploit_id = %s
            """,
            (exploit_id,),
        )
        row = cur.fetchone()
    if row is None:
        raise agents.ToolError(
            "No exploit " + str(exploit_id) + " in the database. Ask for a valid exploit_id."
        )
    return _plain(row)


@agents.tool
def list_platforms() -> dict[str, Any]:
    """List the platforms that have log samples in the database, with the sample count of each.

    Use it when the platform value of the request matches no sample: pick from
    this list the platform that covers it (windows_x86 for instance is covered
    by windows).
    """
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT platform, count(*) AS sample_count FROM tab_sample GROUP BY platform ORDER BY platform"
        )
        rows = [_plain(row) for row in cur.fetchall()]
    return {"platforms": rows}


@agents.tool
def list_samples(
    platform: Annotated[str, Field(description="Platform name, from the request or from list_platforms.")],
    keyword: Annotated[
        str | None,
        Field(description="Optional word to keep only the samples whose title or point_of_interest mentions it."),
    ] = None,
    offset: Annotated[int, Field(description="Number of catalogue entries to skip, for paging.", ge=0)] = 0,
) -> dict[str, Any]:
    """List the log samples stored for a platform: id, title and point_of_interest, never the content.

    This is the catalogue you browse to choose which samples are pertinent to
    the exploit; fetch the chosen ones with get_sample. Never fetch them all.
    """
    query = "SELECT id, platform, title, point_of_interest FROM tab_sample WHERE platform = %s"
    params: list[Any] = [platform]
    if keyword:
        query += " AND (title ILIKE %s OR point_of_interest::text ILIKE %s)"
        like = "%" + keyword + "%"
        params += [like, like]
    query += " ORDER BY id LIMIT %s OFFSET %s"
    params += [CATALOGUE_PAGE_SIZE + 1, offset]
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(query, tuple(params))
        rows = [_plain(row) for row in cur.fetchall()]
    has_more = len(rows) > CATALOGUE_PAGE_SIZE
    rows = rows[:CATALOGUE_PAGE_SIZE]
    return {
        "platform": platform,
        "keyword": keyword,
        "samples": [
            {
                "sample_id": row["id"],
                "platform": row["platform"],
                "title": row["title"],
                "point_of_interest": row["point_of_interest"],
            }
            for row in rows
        ],
        "has_more": has_more,
        "next_offset": offset + CATALOGUE_PAGE_SIZE if has_more else None,
    }


@agents.tool
def get_sample(
    sample_id: Annotated[int, Field(description="Sample identifier, from list_samples.")],
    offset: Annotated[
        int, Field(description="Character position to resume a large sample from (next_offset of a previous call).", ge=0)
    ] = 0,
) -> dict[str, Any]:
    """Read the content of one chosen log sample.

    Large samples arrive in chunks: call again with the returned next_offset
    while truncated is true, and stop as soon as you have read enough.
    """
    with db_connect() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, platform, title, length(sample_content) AS total_chars,
                   substr(sample_content, %s, %s) AS chunk
            FROM tab_sample
            WHERE id = %s
            """,
            (offset + 1, SAMPLE_CHUNK_CHARS, sample_id),
        )
        row = cur.fetchone()
    if row is None:
        raise agents.ToolError(
            "No sample " + str(sample_id) + " in the database. Use list_samples to find valid sample ids."
        )
    chunk: str = row["chunk"] or ""
    next_offset = offset + len(chunk)
    truncated = next_offset < row["total_chars"]
    return {
        "sample_id": row["id"],
        "platform": row["platform"],
        "title": row["title"],
        "sample_content": chunk,
        "truncated": truncated,
        "next_offset": next_offset if truncated else None,
        "total_chars": row["total_chars"],
    }
