from reel_dns.policy.decision import Verdict, decide
from reel_dns.protocol.capture import capture
from reel_dns.storage import advice, groups as group_view, policies
from reel_dns.storage.history import append
from reel_dns.values import decode, encode, fingerprint, require


def retrieve(db, identifier):
    row = db.first("SELECT * FROM observations WHERE id=?", identifier)
    if row is None:
        return None
    return {"observation": decode(row["meta"]), "policy": row["policy_id"],
            "verdict": decode(row["decision"]), "action": row["action"]}


def analyze(db, raw, at, millis):
    receipt = capture(raw)
    stamp = fingerprint(receipt.document)
    require(receipt.millis <= millis + 5000, "future_capture", "观察时间晚于记录时间")
    prior = db.first("SELECT fingerprint FROM observations WHERE id=?", receipt.id)
    if prior:
        require(prior["fingerprint"] == stamp, "capture_conflict", "采集编号已绑定其他证据")
        return {**retrieve(db, receipt.id), "repeated": True}
    catalog = policies.current(db, receipt.millis)
    verdict = decide(catalog, receipt) if catalog else Verdict("denied", "policy_missing")
    action, state, expires = advice.intend(db, receipt, verdict, catalog)
    chosen = catalog.id if catalog else None
    db.execute(
        "INSERT INTO observations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        receipt.id, stamp, chosen, receipt.site, receipt.question.owner, receipt.question.variant, receipt.millis,
        encode(receipt.document), receipt.wire, encode(verdict.as_json()), action,
    )
    if state:
        advice.store(db, receipt, catalog, state, expires)
    group_note = group_view.snapshot_for_ingest(db, receipt, catalog)
    event = {"kind": "analysis", "id": receipt.id, "policy": chosen, "time": at,
             "input": stamp, "verdict": fingerprint(verdict.as_json()), "action": action}
    if group_note is not None:
        event["group"] = group_note
    append(db, event)
    return {**retrieve(db, receipt.id), "repeated": False}
