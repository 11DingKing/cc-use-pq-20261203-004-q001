import base64
import hashlib

from reel_dns.policy.catalog import load
from reel_dns.policy.decision import Verdict, decide
from reel_dns.protocol.capture import capture
from reel_dns.storage.history import page
from reel_dns.storage.policies import recover
from reel_dns.storage.recompute import Replay
from reel_dns.values import Problem, decode, fingerprint, require


def rehydrate(metadata, wire):
    raw = dict(metadata)
    expected = raw.pop("wire_sha256")
    if raw["tls"] is None:
        raw.pop("tls")
    if wire is None:
        require(expected is None, "wire_integrity", "留存报文缺失")
    else:
        require(expected == hashlib.sha256(wire).hexdigest(), "wire_integrity", "留存报文摘要变化")
        raw["message"] = base64.b64encode(wire).decode("ascii")
    item = capture(raw)
    require(item.document == metadata, "capture_integrity", "采集描述形态变化")
    return item


def compare_fact(db, event, replay):
    row = db.first("SELECT * FROM observations WHERE id=?", event["id"])
    if not row:
        return "lost_observation"
    try:
        receipt = rehydrate(decode(row["meta"]), row["wire"])
        stamp = fingerprint(receipt.document)
        if (stamp != row["fingerprint"] or stamp != event["input"] or receipt.millis != row["captured"]
                or receipt.site != row["site"] or receipt.question.owner != row["owner"]
                or receipt.question.variant != row["variant"]):
            return "observation_binding"
        catalog = db.first("SELECT * FROM policy_sets WHERE starts<=? ORDER BY starts DESC LIMIT 1", receipt.millis)
        if catalog:
            current = recover(catalog)
            verdict = decide(current, receipt)
            policy = current.id
        else:
            current = None
            verdict = Verdict("denied", "policy_missing")
            policy = None
        if policy != row["policy_id"] or policy != event["policy"] or row["action"] != event["action"]:
            return "observation_policy"
        canonical = verdict.as_json()
        if canonical != decode(row["decision"]) or fingerprint(canonical) != event["verdict"]:
            return "decision_changed"
        if replay.expected(receipt, current, verdict, row["captured"]) != row["action"]:
            return "cache_action_changed"
        return None
    except (Problem, KeyError, TypeError, ValueError):
        return "observation_unreadable"


def verify_policies(db, items):
    previous = None
    output = []
    for row in db.all("SELECT * FROM policy_sets ORDER BY starts"):
        event = items.pop(row["id"], None)
        if event is None:
            output.append({"policy": row["id"], "cause": "policy_log_missing"})
            continue
        try:
            candidate = recover(row)
            require(candidate.digest == event["digest"] and event["previous"] == previous,
                    "policy_chain", "政策日志链不符")
            previous = candidate.digest
        except (ValueError, KeyError, TypeError):
            output.append({"policy": row["id"], "cause": "policy_binding"})
    output.extend({"policy": identifier, "cause": "policy_missing"} for identifier in items)
    return output


def verify_advice(db, projection):
    issues = []
    for row in db.all("SELECT * FROM advice"):
        key = (row["site"], row["owner"], row["variant"], row["policy_id"])
        expected = projection.pop(key, None)
        actual = (row["observation_id"], row["captured"], row["state"], row["expires"])
        if actual != expected:
            issues.append({"scope": list(key), "cause": "advice_projection"})
    issues.extend({"scope": list(key), "cause": "advice_missing"} for key in projection)
    return issues


def verify(db):
    from reel_dns.storage.incidents import verify as verify_incidents

    tail = db.first("SELECT max(seq) AS n FROM logs")["n"] or 0
    require(tail <= 10000, "audit_limit", "完整核对最多处理一万条日志")
    issues = []
    policies = {}
    seen = set()
    cache = Replay()
    reviews = {}
    incidents = {}
    cursor = {"after": 0}
    while cursor:
        margin = page(db, limit=100, **cursor)
        issues.extend(margin["issues"])
        for row in margin["events"]:
            entry = row["entry"]
            kind = entry["kind"]
            if kind == "policy":
                policies[entry["policy"]] = entry
            elif kind == "analysis":
                why = compare_fact(db, entry, cache)
                identifier = entry["id"]
                if why or identifier in seen:
                    issues.append({"seq": row["seq"], "cause": why or "duplicate_observation_log"})
                    continue
                seen.add(identifier)
            elif kind in ("proposed", "approved", "withdrawn"):
                reviews[entry["review"]] = (row["seq"], entry)
            elif kind in ("incident_open", "incident_cleared", "incident_closed"):
                incidents[entry["incident"]] = entry
            else:
                issues.append({"seq": row["seq"], "cause": "unknown_event"})
        cursor = margin["next"]
    for row in db.all("SELECT id FROM observations"):
        if row["id"] not in seen:
            issues.append({"id": row["id"], "cause": "observation_log_missing"})
    for row in db.all("SELECT * FROM reviews"):
        found = reviews.pop(row["id"], None)
        if found is None:
            issues.append({"review": row["id"], "cause": "review_log_missing"})
            continue
        seq, entry = found
        if (row["state"] != entry["kind"] or row["digest"] != entry["digest"]
                or row["digest"] != fingerprint({"expected": row["expected"], "policy": decode(row["proposed"])})):
            issues.append({"seq": seq, "cause": "review_projection"})
        if row["state"] == "approved" and (entry["operator"] != row["operator"] or entry["time"] != row["reviewed_at"]):
            issues.append({"seq": seq, "cause": "approval_projection"})
        if fingerprint(decode(row["report"])) != entry["report"]:
            issues.append({"seq": seq, "cause": "review_report_integrity"})
    issues.extend({"review": key, "cause": "review_missing"} for key in reviews)
    issues += verify_policies(db, policies)
    issues += verify_advice(db, cache.materialized())
    issues += verify_incidents(db, incidents)
    return {"ok": not issues, "through": tail, "issues": issues}
