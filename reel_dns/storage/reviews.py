from reel_dns.policy.catalog import load
from reel_dns.policy.review import project
from reel_dns.storage import policies
from reel_dns.storage.history import append
from reel_dns.storage.projection import rehydrate
from reel_dns.values import decode, encode, fingerprint, handle, hash_id, require, shape


def read(db, name):
    row = db.first("SELECT * FROM reviews WHERE id=?", name)
    if not row:
        return None
    return {key: (decode(row[key]) if key in ("proposed", "report") else row[key]) for key in row.keys()}


def expected_digest(latest):
    return latest.digest if latest else None


def propose(db, raw, operator, at):
    shape(raw, ("id", "expected", "policy"))
    key = handle(raw["id"])
    expected = hash_id(raw["expected"]) if raw["expected"] is not None else None
    wanted = load(raw["policy"])
    descriptor = {"expected": expected, "policy": wanted.document}
    stamp = fingerprint(descriptor)
    prior = read(db, key)
    if prior:
        require(prior["digest"] == stamp, "review_conflict", "审查编号已使用")
        return prior
    latest = policies.current(db)
    require(expected == expected_digest(latest), "review_stale", "政策基线已改变")
    require(latest is None or wanted.millis > latest.millis,
            "policy_time_order", "新政策必须晚于现有政策")
    report = project(db, latest, wanted, rehydrate)
    db.execute("INSERT INTO reviews VALUES (?,?,?,?,?,'proposed',NULL,NULL)",
               key, stamp, expected, encode(wanted.document), encode(report))
    append(db, {"kind": "proposed", "review": key, "time": at, "operator": operator,
                "digest": stamp, "report": fingerprint(report)})
    return read(db, key)


def resolve(db, name, choice, operator, at, raw):
    shape(raw, ("digest", "report"))
    sha = hash_id(raw["digest"])
    report_sha = hash_id(raw["report"])
    previous = read(db, name)
    require(previous is not None, "unknown_review", "审查编号不存在")
    require(previous["digest"] == sha and fingerprint(previous["report"]) == report_sha,
            "review_evidence_mismatch", "核对对象与记录不符")
    if previous["state"] == choice:
        require(previous["operator"] == operator, "review_operator_changed", "审查已由另一经办人办理")
        return previous
    require(previous["state"] == "proposed", "review_closed", "审查已结束")
    latest = policies.current(db)
    if choice == "approved":
        require(previous["expected"] == expected_digest(latest), "review_stale", "政策基线已改变")
        target = load(previous["proposed"])
        refreshed = project(db, latest, target, rehydrate)
        require(fingerprint(refreshed) == report_sha, "review_data_changed", "最近采集证据已变化，须重新准备审查")
        policies.register(db, target, at, operator, review=name)
    db.execute("UPDATE reviews SET state=?,reviewed_at=?,operator=? WHERE id=?", choice, at, operator, name)
    append(db, {"kind": choice, "review": name, "time": at, "operator": operator,
                "digest": sha, "report": report_sha})
    return read(db, name)
