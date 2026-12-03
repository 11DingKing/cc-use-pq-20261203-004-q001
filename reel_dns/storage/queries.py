from collections import defaultdict

from reel_dns.policy.catalog import load
from reel_dns.policy.decision import decide
from reel_dns.storage import advice, policies
from reel_dns.storage.projection import rehydrate
from reel_dns.values import decode, handle, integer, name, one_of, require, shape, timestamp, to_wire_time


def normalize_filter(raw):
    shape(raw, ["from", "until"], ["site", "name", "type", "status", "after", "limit"])
    start = timestamp(raw["from"])
    finish = timestamp(raw["until"])
    require(start <= finish and finish - start <= 7 * 86400 * 1000,
            "query_date_range", "查询时段不得超过七日")
    cursor = integer(raw.get("after", 0), 0, 2**63 - 101)
    limit = integer(raw.get("limit", 50), 1, 100)
    filters = [("captured>=?", start), ("captured<=?", finish)]
    if "site" in raw:
        filters.append(("site=?", handle(raw["site"])))
    if "name" in raw:
        filters.append(("owner=?", name(raw["name"])))
    if "type" in raw:
        filters.append(("variant=?", one_of(raw["type"], ("A", "AAAA"))))
    if "status" in raw:
        status = one_of(raw["status"], ("answer", "nxdomain", "nodata", "unavailable", "incomplete", "denied"))
        filters.append(("json_extract(decision,'$.status')=?", status))
    return filters, cursor, limit


def selected(db, raw):
    filters, cursor, limit = normalize_filter(raw)
    clauses = [item[0] for item in filters]
    parameters = [item[1] for item in filters]
    query = f"SELECT rowid AS cursor,* FROM observations WHERE {' AND '.join(clauses)} AND rowid>? ORDER BY rowid LIMIT ?"
    rows = db.all(query, *parameters, cursor, limit + 1)
    return rows[:limit], rows[limit - 1]["cursor"] if len(rows) > limit else None


def history(db, filters):
    rows, cursor = selected(db, filters)
    return {
        "items": [{
            "cursor": row["cursor"],
            "observation": decode(row["meta"]),
            "policy": row["policy_id"],
            "verdict": decode(row["decision"]),
            "action": row["action"],
        } for row in rows],
        "next": cursor,
    }


def score_replay(db, raw):
    shape(raw, ["candidate", "scope"])
    proposed = load(raw["candidate"])
    rows, cursor = selected(db, raw["scope"])
    items = []
    classes = defaultdict(int)
    for row in rows:
        metadata = decode(row["meta"])
        observed = rehydrate(metadata, row["wire"])
        current = decide(proposed, observed).as_json()
        prior = decode(row["decision"])
        if current == prior:
            difference = "same"
        elif current["status"] != prior["status"]:
            difference = "disposition"
        elif (current["addresses"], current["aliases"]) != (prior["addresses"], prior["aliases"]):
            difference = "target"
        elif current["ttl"] != prior["ttl"]:
            difference = "lifetime"
        else:
            difference = "reason"
        classes[difference] += 1
        items.append({"id": observed.id, "site": observed.site, "captured": observed.time,
                      "previous_policy": row["policy_id"], "previous": prior, "candidate": current,
                      "change": difference})
    return {"policy": proposed.id, "candidate_digest": proposed.digest, "items": items,
            "summary": dict(classes), "next": cursor}


def inventory_status(db, raw):
    shape(raw, ["site", "items", "reference"])
    site = handle(raw["site"])
    at = timestamp(raw["reference"])
    catalog = policies.current(db, at)
    items = raw["items"]
    require(isinstance(items, list) and 1 <= len(items) <= 100, "scope_limit", "应提供一到一百个查询对象")
    result = []
    seen = set()
    for line in items:
        shape(line, ["name", "type"])
        host = name(line["name"])
        variant = one_of(line["type"], ("A", "AAAA"))
        require((host, variant) not in seen, "duplicate_question", "同一清单内问题重复")
        seen.add((host, variant))
        guidance = advice.evaluate(db, (site, host, variant), catalog, at)
        result.append({"owner": host, "type": variant, **guidance})
    return {"site": site, "reference": to_wire_time(at), "items": result}


def trends(db, filters):
    rows, cursor = selected(db, filters)
    counts = defaultdict(lambda: {"outcomes": defaultdict(int), "resolvers": defaultdict(int), "latest": None})
    for row in rows:
        metadata, verdict = decode(row["meta"]), decode(row["decision"])
        site = counts[(metadata["site"], row["policy_id"] or "-")]
        site["outcomes"][verdict["status"]] += 1
        site["resolvers"][metadata["resolver"]] += 1
        value = to_wire_time(row["captured"])
        if site["latest"] is None or value > site["latest"]:
            site["latest"] = value
    output = [
        {"site": site, "policy": policy if policy != "-" else None,
         "outcomes": dict(count["outcomes"]), "resolvers": dict(count["resolvers"]),
         "latest": count["latest"]}
        for (site, policy), count in sorted(counts.items())
    ]
    return {"groups": output, "matched": len(rows), "next": cursor}
