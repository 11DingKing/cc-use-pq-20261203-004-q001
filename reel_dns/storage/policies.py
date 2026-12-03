from reel_dns.policy.catalog import load
from reel_dns.storage.history import append
from reel_dns.values import decode, encode, require


def current(db, at=None):
    if at is None:
        row = db.first("SELECT * FROM policy_sets ORDER BY starts DESC LIMIT 1")
    else:
        row = db.first("SELECT * FROM policy_sets WHERE starts<=? ORDER BY starts DESC LIMIT 1", at)
    return recover(row) if row else None


def recover(row):
    item = load(decode(row["configuration"]))
    require(item.digest == row["digest"] and item.id == row["id"] and item.millis == row["starts"],
            "policy_integrity", "政策记录与指纹不一致")
    return item


def register(db, item, at, actor, review=None):
    last = current(db)
    duplicate = db.first("SELECT digest FROM policy_sets WHERE id=?", item.id)
    if duplicate:
        require(duplicate["digest"] == item.digest, "duplicate_policy", "政策编号已指向其他内容")
        return {"policy": item.id, "digest": item.digest, "repeated": True}
    existing = db.first("SELECT max(captured) AS last FROM observations")["last"]
    require(not last or item.millis > last.millis, "policy_time_order", "政策生效时间需单调递增")
    require(existing is None or item.millis > existing,
            "retroactive_policy", "不能修改已经记录的采集时点适用政策")
    db.execute("INSERT INTO policy_sets VALUES (?,?,?,?)", item.id, item.millis, item.digest, encode(item.document))
    append(db, {"kind": "policy", "policy": item.id, "digest": item.digest, "actor": actor, "time": at,
                "previous": last.digest if last else None, "review": review})
    return {"policy": item.id, "digest": item.digest, "repeated": False}
