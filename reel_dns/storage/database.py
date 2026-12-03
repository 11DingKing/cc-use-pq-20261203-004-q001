from contextlib import contextmanager
import sqlite3

from reel_dns.values import require


SCHEMA = (
    """CREATE TABLE policy_sets(
        id TEXT PRIMARY KEY,
        starts INTEGER UNIQUE NOT NULL,
        digest TEXT UNIQUE NOT NULL,
        configuration TEXT NOT NULL
    ) STRICT""",
    """CREATE TABLE logs(
        seq INTEGER PRIMARY KEY,
        predecessor TEXT NOT NULL,
        fingerprint TEXT UNIQUE NOT NULL,
        body TEXT NOT NULL
    ) STRICT""",
    """CREATE TABLE observations(
        id TEXT PRIMARY KEY,
        fingerprint TEXT NOT NULL,
        policy_id TEXT REFERENCES policy_sets(id),
        site TEXT NOT NULL,
        owner TEXT NOT NULL,
        variant TEXT NOT NULL,
        captured INTEGER NOT NULL,
        meta TEXT NOT NULL,
        wire BLOB,
        decision TEXT NOT NULL,
        action TEXT NOT NULL
    ) STRICT""",
    """CREATE INDEX observations_by_service
       ON observations(site,owner,variant,captured,id)""",
    """CREATE TABLE advice(
        site TEXT NOT NULL,
        owner TEXT NOT NULL,
        variant TEXT NOT NULL,
        policy_id TEXT NOT NULL REFERENCES policy_sets(id),
        observation_id TEXT NOT NULL REFERENCES observations(id),
        captured INTEGER NOT NULL,
        expires INTEGER,
        state TEXT NOT NULL CHECK (state IN ('usable','withdrawn','conflict')),
        PRIMARY KEY(site,owner,variant,policy_id),
        CHECK ((state = 'usable') = (expires IS NOT NULL))
    ) STRICT""",
    """CREATE TABLE incidents(
        id TEXT PRIMARY KEY,
        observation TEXT UNIQUE NOT NULL REFERENCES observations(id),
        snapshot TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('open','cleared','closed')),
        assigned TEXT NOT NULL,
        record TEXT NOT NULL
    ) STRICT""",
    """CREATE INDEX incidents_by_status ON incidents(status,id)""",
    """CREATE TABLE reviews(
        id TEXT PRIMARY KEY,
        digest TEXT NOT NULL,
        expected TEXT,
        proposed TEXT NOT NULL,
        report TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('proposed','approved','withdrawn')),
        reviewed_at TEXT,
        operator TEXT
    ) STRICT""",
)


class Storage:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None, timeout=4)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            with self.write():
                version = self.db.execute("PRAGMA user_version").fetchone()[0]
                require(version in (0, 1), "unsupported_schema", "未知记录库版本")
                if version == 0:
                    for sql in SCHEMA:
                        self.db.execute(sql)
                    self.db.execute("PRAGMA user_version=1")
        except BaseException:
            self.db.close()
            raise

    def execute(self, sql, *parameters):
        return self.db.execute(sql, parameters)

    def first(self, sql, *parameters):
        return self.execute(sql, *parameters).fetchone()

    def all(self, sql, *parameters):
        return self.execute(sql, *parameters).fetchall()

    @contextmanager
    def transaction(self, begin):
        self.db.execute(begin)
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def write(self):
        return self.transaction("BEGIN IMMEDIATE")

    def read(self):
        return self.transaction("BEGIN")

    def close(self):
        self.db.close()
