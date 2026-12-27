from pathlib import Path

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from .config import DATABASE_URL

pool = ConnectionPool(DATABASE_URL, min_size=1, max_size=10, open=False, kwargs={"row_factory": dict_row})


def init():
    pool.open(wait=True, timeout=60)
    with pool.connection() as c:
        c.execute("select pg_advisory_xact_lock(727274)")  # api and worker start together
        c.execute((Path(__file__).parent.parent / "schema.sql").read_text())


def rows(sql, *args):
    with pool.connection() as c:
        return c.execute(sql, args).fetchall()


def one(sql, *args):
    with pool.connection() as c:
        return c.execute(sql, args).fetchone()


def run(sql, *args):
    with pool.connection() as c:
        return c.execute(sql, args).rowcount


def queue_pull(repo_id, p, again=False):
    """Queue a check, unless this exact commit was checked already."""
    return one("""insert into pulls (repo_id, number, title, body, author, base_ref, head_sha) values (%s,%s,%s,%s,%s,%s,%s)
        on conflict (repo_id, number) do update set title=excluded.title, body=excluded.body, base_ref=excluded.base_ref, head_sha=excluded.head_sha, status='queued', error=null, created_at=now()
        where pulls.status not in ('queued','running') and (%s or pulls.head_sha<>excluded.head_sha) returning id""",
        repo_id, *(p[k] for k in ("number", "title", "body", "author", "base_ref", "head_sha")), again)


def get_setting(key):
    row = one("select value from settings where key=%s", key)
    return row["value"] if row else None


def set_setting(key, value):
    run("insert into settings values (%s,%s) on conflict (key) do update set value=excluded.value", key, Jsonb(value))
