"""Pass the module's own values through the usual mistakes on real drivers; print every error text.

usage: databases.py <out.json>. One row: [engine, driver, place, value, message, trace line].
"""
import asyncio
import json
import random
import sqlite3
import sys
import time

sys.path.insert(0, "/repo")
from recon.injection_points.core import probes  # noqa: E402

import asyncpg  # noqa: E402
import mysql.connector  # noqa: E402
import psycopg  # noqa: E402
import psycopg2  # noqa: E402
import pymssql  # noqa: E402
import pymysql  # noqa: E402
import sqlalchemy  # noqa: E402

PLACES = {
    "text": "select name from p where name='%s'", "number": "select name from p where price=%s",
    "like": "select name from p where name like '%%%s%%'", "brackets": "select name from p where (name='%s' and price>0)",
    "order by": "select name from p order by %s", "limit": "select name from p limit %s",
}
ORIGINAL = {"number": "5", "order by": "name", "limit": "5"}
MSSQL = dict(PLACES, limit="select top (%s) name from p")


def values(original):
    rng = random.Random(7)
    return {"'": probes.quote(original, rng, "'").value, '"': probes.quote(original, rng, '"').value,
            "crude": probes.crude(original, rng, probes.GROUPS).value}


def wait(connect):
    for _ in range(90):
        try:
            return connect()
        except Exception:
            time.sleep(1)
    return connect()


def cursor(connection):
    def run(query):
        c = connection.cursor()
        c.execute(query)
        c.fetchall()
    return run


async def _asyncpg(query):
    connection = await asyncpg.connect(host="pg", user="postgres", password="x")
    try:
        await connection.fetch(query)
    finally:
        await connection.close()


pg = "host=pg user=postgres password=x"
a = wait(lambda: psycopg2.connect(pg))
a.autocommit = True
a.cursor().execute("create table p(name text, price int); insert into p values('acme', 5)")
b = psycopg.connect(pg, autocommit=True)
e = sqlalchemy.create_engine("postgresql+psycopg2://postgres:x@pg/postgres").connect().execution_options(
    isolation_level="AUTOCOMMIT")
m = wait(lambda: pymysql.connect(host="my", user="root", password="x", database="d"))
m.cursor().execute("create table p(name varchar(20), price int)")
n = mysql.connector.connect(host="my", user="root", password="x", database="d")
s = wait(lambda: pymssql.connect(server="ms", user="sa", password="Str0ng-Pass", autocommit=True))
s.cursor().execute("create table p(name varchar(20), price int)")
lite = sqlite3.connect(":memory:")
lite.execute("create table p(name text, price int)")
DRIVERS = [
    ("postgresql", "psycopg2", cursor(a)), ("postgresql", "psycopg3", cursor(b)),
    ("postgresql", "asyncpg", lambda q: asyncio.run(_asyncpg(q))),
    ("postgresql", "sqlalchemy", lambda q: e.execute(sqlalchemy.text(q)).fetchall()),
    ("mysql", "pymysql", cursor(m)), ("mysql", "connector", cursor(n)),
    ("mssql", "pymssql", cursor(s)), ("sqlite", "sqlite3", lambda q: lite.execute(q).fetchall()),
]
rows = []
for engine, driver, run in DRIVERS:
    for place, query in (MSSQL if engine == "mssql" else PLACES).items():
        for label, value in values(ORIGINAL.get(place, "acme")).items():
            try:
                run(query % value)
            except Exception as exc:
                rows.append([engine, driver, place, label, str(exc), f"{type(exc).__module__}.{type(exc).__name__}: {exc}"])
json.dump(rows, open(sys.argv[1], "w"))
print(len(rows), "error texts from Python drivers")
