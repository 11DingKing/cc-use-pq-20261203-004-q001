from collections import Counter

from reel_dns.protocol.message import parse
from reel_dns.storage.projection import rehydrate
from reel_dns.values import Problem, decode, handle, require


def summarize(db, identifier):
    row = db.first("SELECT * FROM observations WHERE id=?", handle(identifier))
    require(row is not None, "not_found", "无此观察")
    identity = decode(row["meta"])
    recorded = decode(row["decision"])
    out = {
        "id": row["id"], "policy": row["policy_id"], "transport": identity["transport"],
        "wire_sha256": identity["wire_sha256"], "question": identity["question"],
        "result": recorded["status"], "reason": recorded["reason"],
        "wire": None, "integrity": "not_available"
    }
    if row["wire"] is None:
        return out
    try:
        original = rehydrate(identity, row["wire"])
        packet = parse(original.wire, original.question)
    except Problem as error:
        return {**out, "integrity": error.code}
    counts = Counter((item.section, item.variant) for item in packet.records)
    out["wire"] = {
        "bytes": len(original.wire), "transaction_match": packet.transaction == original.token,
        "rcode": packet.rcode, "truncated": packet.truncated, "recursion_available": packet.recursive,
        "records": [{"section": section, "type": kind, "count": count}
                    for (section, kind), count in sorted(counts.items())]
    }
    return {**out, "integrity": "verified"}
