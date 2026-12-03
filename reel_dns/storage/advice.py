from reel_dns.policy.catalog import check_peer
from reel_dns.policy.decision import RETAINABLE
from reel_dns.values import decode, to_wire_time


def signature(verdict):
    return (verdict["status"], tuple(verdict["addresses"]), tuple(verdict["aliases"]),
            verdict["authoritative_zone"])


def find(db, scope, policy):
    return db.first("""SELECT advice.*,o.decision FROM advice JOIN observations o
                       ON o.id=advice.observation_id
                       WHERE advice.site=? AND advice.owner=? AND advice.variant=? AND advice.policy_id=?""",
                    *scope, policy)


def intend(db, receipt, verdict, catalog):
    if catalog is None or verdict.route is None:
        return "audit_only", None, None
    if verdict.status not in (*RETAINABLE, "denied"):
        return "audit_only", None, None
    site = catalog.sites[receipt.site]
    rule = site.route(receipt.question.owner)
    if check_peer(site, rule, receipt):
        return "audit_only", None, None
    scope = (receipt.site, receipt.question.owner, receipt.question.variant)
    previous = find(db, scope, catalog.id)
    if previous and previous["captured"] > receipt.millis:
        return "historical_only", None, None
    state = "usable" if verdict.status in RETAINABLE and verdict.ttl else "withdrawn"
    end = receipt.millis + verdict.ttl * 1000 if state == "usable" else None
    if previous and previous["captured"] == receipt.millis:
        same = signature(decode(previous["decision"])) == signature(verdict.as_json())
        if previous["state"] == "conflict" or previous["state"] != state or not same:
            return "same_time_conflict", "conflict", None
        if state == "usable" and end < previous["expires"]:
            return "shorter_lifetime", state, end
        return "equivalent", None, None
    return ("stored" if state == "usable" else "withdrawn"), state, end


def store(db, receipt, catalog, state, expires):
    db.execute("""INSERT INTO advice VALUES (?,?,?,?,?,?,?,?)
                  ON CONFLICT(site,owner,variant,policy_id) DO UPDATE SET
                    observation_id=excluded.observation_id,captured=excluded.captured,
                    expires=excluded.expires,state=excluded.state""",
               receipt.site, receipt.question.owner, receipt.question.variant, catalog.id,
               receipt.id, receipt.millis, expires, state)


def evaluate(db, scope, policy, at):
    row = find(db, scope, policy.id) if policy else None
    if not row:
        return {"state": "missing", "policy": policy.id if policy else None}
    if row["captured"] > at:
        return {"state": "unavailable_at_time", "policy": policy.id}
    result = {"state": row["state"], "policy": policy.id, "observation": row["observation_id"],
              "captured": to_wire_time(row["captured"])}
    if row["state"] == "usable":
        result["expires"] = to_wire_time(row["expires"])
        if at < row["expires"]:
            result["value"] = decode(row["decision"])
        else:
            result["state"] = "expired"
    return result
