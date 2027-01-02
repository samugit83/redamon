"""The lab's made-up data, and one connection per request to each database."""

from __future__ import annotations

import os
import time

import psycopg2
import pymysql

PRODUCTS = [
    (1, "SH-100", "shoes", "acme", "Trail running shoes", 80, 12),
    (2, "SH-200", "shoes", "zenith", "Leather city shoes", 120, 3),
    (3, "JK-100", "jacket", "acme", "Rain jacket", 95, 7),
    (4, "JK-200", "jacket", "polar", "Winter jacket", 190, 0),
    (5, "HT-100", "hat", "acme", "Wool hat", 20, 44),
    (6, "SK-100", "socks", "polar", "Merino socks", 12, 130),
]
REPORTS = [("monthly", "Monthly sales", 48210), ("weekly", "Weekly sales", 11002)]
COLUMNS = ("id", "sku", "category", "brand", "title", "price", "stock")


def pg():
    connection = psycopg2.connect(host=os.environ["PG_HOST"], user="lab", password="lab",
                                  dbname="lab", connect_timeout=5)
    connection.autocommit = True
    return connection


def _retry(connect, tries: int = 60):
    for _ in range(tries):
        try:
            return connect()
        except Exception:  # noqa: BLE001 - a database that is still starting
            time.sleep(1)
    return connect()


def seed_pg() -> None:
    with _retry(pg) as connection, connection.cursor() as cur:
        cur.execute("drop table if exists products; drop table if exists reports;"
                    "create table products(id int, sku text, category text, brand text, title text,"
                    " price int, stock int);"
                    "create table reports(code text, title text, total int);"
                    "drop table if exists cart; create table cart(sku text, amount int)")
        for row in PRODUCTS:
            cur.execute("insert into products values (%s,%s,%s,%s,%s,%s,%s)", row)
        for row in REPORTS:
            cur.execute("insert into reports values (%s,%s,%s)", row)
        for row in PRODUCTS:
            cur.execute("insert into cart values (%s, 1)", (row[1],))


def pg_rows(sql: str, args=None) -> list:
    connection = pg()
    try:
        with connection.cursor() as cur:
            cur.execute(sql, args) if args is not None else cur.execute(sql)
            return cur.fetchall() if cur.description else []
    finally:
        connection.close()


def my():
    return pymysql.connect(host=os.environ["MYSQL_HOST"], user="lab", password="lab", database="lab",
                           autocommit=True, connect_timeout=5)


def seed_my() -> None:
    connection = _retry(my)
    try:
        with connection.cursor() as cur:
            cur.execute("drop table if exists products")
            cur.execute("create table products(id int, sku varchar(20), category varchar(20), brand varchar(20),"
                        " title varchar(60), price int, stock int)")
            cur.executemany("insert into products values (%s,%s,%s,%s,%s,%s,%s)", PRODUCTS)
    finally:
        connection.close()


def my_rows(sql: str, args=None) -> list:
    connection = my()
    try:
        with connection.cursor() as cur:
            cur.execute(sql, args)
            return list(cur.fetchall())
    finally:
        connection.close()


LDAP_BASE = "dc=lab,dc=example"
STAFF = [("Anna", "Rossi", "sales"), ("Bruno", "Verdi", "support"), ("Carla", "Neri", "sales")]


def _ldap(user: str | None = None, password: str | None = None):
    import ldap3
    server = ldap3.Server(os.environ["LDAP_HOST"], connect_timeout=5)
    return ldap3.Connection(server, user=user, password=password, auto_bind=True, raise_exceptions=False)


def seed_ldap() -> None:
    connection = _retry(lambda: _ldap(f"cn=admin,{LDAP_BASE}", "lab"))
    for first, last, team in STAFF:
        connection.add(f"cn={first},{LDAP_BASE}", ["inetOrgPerson"], {"sn": last, "departmentNumber": team})
    connection.unbind()


def ldap_search(query: str) -> list:
    connection = _ldap(f"cn=admin,{LDAP_BASE}", "lab")
    try:
        connection.search(LDAP_BASE, query, attributes=["cn", "sn", "departmentNumber"])
        return sorted([str(e.cn), str(e.sn), str(e.departmentNumber)] for e in connection.entries)
    finally:
        connection.unbind()


def seed() -> None:
    """Each database the compose file names. One that is not configured is skipped."""
    for variable, step in (("PG_HOST", seed_pg), ("MYSQL_HOST", seed_my), ("LDAP_HOST", seed_ldap)):
        if os.environ.get(variable):
            step()
