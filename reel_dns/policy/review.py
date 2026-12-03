from reel_dns.policy.decision import decide
from reel_dns.values import decode, integer


def binding(site, host):
    if site is None:
        return {"route": None}
    item = site.route(host)
    if item is None:
        return {"route": None}
    resolvers = []
    for key in item.resolvers:
        peer = site.resolvers[key]
        resolvers.append({
            "id": key, "addresses": [str(ip) for ip in peer.endpoints],
            "transports": list(peer.transports), "tls_name": peer.tls_name
        })
    return {
        "route": item.id, "resolvers": resolvers, "names": list(item.alias_suffixes),
        "networks": [str(ip) for ip in item.addresses], "ttl": item.ttl_ceiling,
        "negative_ttl": item.negative_ceiling, "alias_limit": item.max_aliases,
    }


def project(db, historical, proposed, capture_from_row, maximum=300):
    integer(maximum, 1, 500)
    query = db.all("""SELECT * FROM (
                         SELECT *,row_number() OVER (
                            PARTITION BY site,owner,variant ORDER BY captured DESC,rowid DESC
                         ) AS preference FROM observations
                      ) WHERE preference=1 ORDER BY captured DESC,id ASC LIMIT ?""", maximum + 1)
    examples = []
    affected = []
    for row in query[:maximum]:
        metadata = decode(row["meta"])
        receipt = capture_from_row(metadata, row["wire"])
        try_route = binding(proposed.sites.get(row["site"]), row["owner"])
        previous_route = binding(historical.sites.get(row["site"]), row["owner"]) if historical else {"route": None}
        result = decide(proposed, receipt)
        prior_result = decode(row["decision"])
        checked = {
            "observation": row["id"], "site": row["site"], "owner": row["owner"], "type": row["variant"],
            "recorded": prior_result["status"], "proposed": result.status,
            "reason": result.reason, "permissions_changed": try_route != previous_route,
        }
        if checked["recorded"] != checked["proposed"] or checked["permissions_changed"]:
            affected.append(checked)
        examples.append(checked)
    missing = [name for name in proposed.sites if not any(row["site"] == name for row in examples)]
    return {"old_policy": historical.id if historical else None, "candidate": proposed.id,
            "scope_limit": maximum, "limited": len(query) > maximum, "affected": affected,
            "without_recent_evidence": sorted(missing), "checked": len(examples)}
