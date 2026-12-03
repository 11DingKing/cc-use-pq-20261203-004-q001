from reel_dns.policy.decision import RETAINABLE
from reel_dns.storage import advice, evidence, policies
from reel_dns.storage.history import append
from reel_dns.values import decode, encode, fingerprint, handle, hash_id, integer, note, one_of, require, shape


def existing(db, key):
    row = db.first("SELECT * FROM incidents WHERE id=?", key)
    if not row:
        return None
    return {"id": row["id"], "observation": row["observation"], "snapshot": row["snapshot"],
            "status": row["status"], "assigned": row["assigned"], "record": decode(row["record"])}


def identified(db, key):
    result = existing(db, handle(key))
    require(result is not None, "unknown_incident", "事件尚未登记")
    return result


def public(db, key):
    return identified(db, key)


def create(db, raw, operator, at):
    shape(raw, ("id", "observation", "assigned", "reason"))
    identifier = handle(raw["id"])
    observed = handle(raw["observation"])
    owner = handle(raw["assigned"])
    reason = note(raw["reason"])
    initial = {"created": at, "created_by": operator, "reason": reason}
    original = evidence.retrieve(db, observed)
    require(original is not None, "unknown_observation", "没有该观察")
    require(original["verdict"]["status"] == "denied" or original["action"] == "same_time_conflict",
            "not_security_signal", "仅有策略拒绝或同刻相互冲突才可登记安全事件")
    digest = fingerprint(original)
    prior = existing(db, identifier)
    if prior:
        require(prior["observation"] == observed and prior["assigned"] == owner
                and prior["record"]["created_by"] == operator and prior["record"]["reason"] == reason,
                "incident_conflict", "事件编号已占用")
        return prior
    require(db.first("SELECT id FROM incidents WHERE observation=?", observed) is None,
            "observation_already_tracked", "此观察已纳入事件")
    db.execute("INSERT INTO incidents VALUES (?,?,?,'open',?,?)",
               identifier, observed, digest, owner, encode(initial))
    append(db, {"kind": "incident_open", "incident": identifier, "time": at,
                "snapshot": digest, "record": fingerprint(initial)})
    return existing(db, identifier)


def determine_recovery(db, case, raw, now):
    recovered = handle(raw["recovery"])
    report = evidence.retrieve(db, recovered)
    require(report is not None, "unknown_observation", "没有恢复观察")
    initial = evidence.retrieve(db, case["observation"])
    require(initial and fingerprint(initial) == case["snapshot"], "incident_binding", "原观察发生变化")
    metadata = initial["observation"]
    other = report["observation"]
    require(metadata["site"] == other["site"] and metadata["question"] == other["question"],
            "recovery_scope", "恢复观察必须对应原场站和原查询")
    require(other["observed_at"] > metadata["observed_at"], "obsolete_recovery", "恢复证据应晚于原事件")
    require(report["verdict"]["status"] in RETAINABLE, "recovery_denied", "恢复观察没有给出符合政策的报文")
    policy = policies.current(db, now)
    scope = (metadata["site"], metadata["question"]["name"], metadata["question"]["type"])
    value = advice.evaluate(db, scope, policy, now)
    require(value["state"] == "usable" and value.get("observation") == recovered
            and report["policy"] == value["policy"],
            "recovery_not_current", "恢复观察尚未成为当前可用依据")
    return recovered


def transition(db, key, raw, reviewer, at, millis):
    shape(raw, ("decision", "reason", "snapshot"), ("recovery",))
    target = one_of(raw["decision"], ("cleared", "closed"))
    comment = note(raw["reason"])
    current = identified(db, key)
    require(hash_id(raw["snapshot"]) == current["snapshot"], "incident_binding", "安全事件依据已改变")
    require(current["assigned"] == reviewer, "not_assigned", "当前操作不属于事件经办人")
    if current["status"] != "open":
        previous = current["record"]["resolution"]
        require(current["status"] == target and previous["reason"] == comment and previous["recovery"] == raw.get("recovery"),
                "incident_finished", "该事件已完成")
        return current
    if target == "cleared":
        require("recovery" in raw, "recovery_required", "清除安全事件需要恢复观察")
        recovered = determine_recovery(db, current, raw, millis)
    else:
        require("recovery" not in raw, "unexpected_recovery", "关闭操作不声明已恢复")
        recovered = None
    current["record"]["resolution"] = {"at": at, "operator": reviewer, "reason": comment, "recovery": recovered}
    db.execute("UPDATE incidents SET status=?,record=? WHERE id=?", target, encode(current["record"]), current["id"])
    append(db, {"kind": "incident_" + target, "incident": current["id"], "time": at,
                "snapshot": current["snapshot"], "record": fingerprint(current["record"])})
    return existing(db, current["id"])


def page(db, filters):
    shape(filters, (), ("after", "limit", "status"))
    after = handle(filters["after"]) if "after" in filters else ""
    limit = integer(filters.get("limit", 25), 1, 100)
    if "status" in filters:
        status = one_of(filters["status"], ("open", "cleared", "closed"))
        records = db.all("SELECT id FROM incidents WHERE status=? AND id>? ORDER BY id LIMIT ?", status, after, limit + 1)
    else:
        records = db.all("SELECT id FROM incidents WHERE id>? ORDER BY id LIMIT ?", after, limit + 1)
    result = [existing(db, item["id"]) for item in records[:limit]]
    return {"items": result, "next": result[-1]["id"] if len(records) > limit else None}


def verify(db, context):
    issues = []
    for row in db.all("SELECT id FROM incidents"):
        record = existing(db, row["id"])
        expected = context.pop(row["id"], None)
        original = evidence.retrieve(db, record["observation"])
        if expected is None or original is None or fingerprint(original) != record["snapshot"]:
            issues.append({"incident": row["id"], "cause": "incident_binding"})
            continue
        kind = "incident_" + record["status"]
        if (expected["kind"] != kind or expected["snapshot"] != record["snapshot"]
                or expected["record"] != fingerprint(record["record"])):
            issues.append({"incident": row["id"], "cause": "incident_projection"})
    issues.extend({"incident": key, "cause": "incident_missing"} for key in context)
    return issues
