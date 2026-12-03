from reel_dns.policy.decision import decide
from reel_dns.policy.groups import FamilyView, classify_group, kind_from_verdict
from reel_dns.values import decode, integer, to_wire_time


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


def group_report(proposed, rows, capture_from_row):
    """按候选政策重算每个登记双栈组的成组结论。

    复用近期每个（场站、域名、类型）的最新观察，先在候选政策下重新判定，
    再用与查询流程相同的分类器配对，保证审查报告与成组查询口径一致。
    """
    latest = {(row["site"], row["owner"], row["variant"]): row for row in rows}
    report = []
    for site in sorted(proposed.sites.values(), key=lambda item: item.id):
        for group in sorted(site.groups, key=lambda item: item.id):
            families = {}
            views = {}
            for family in ("A", "AAAA"):
                row = latest.get((site.id, group.name, family))
                if row is None:
                    families[family] = {"observation": None, "captured": None,
                                        "status": None, "reason": "no_recent_observation",
                                        "addresses": []}
                    views[family] = FamilyView("missing")
                    continue
                metadata = decode(row["meta"])
                receipt = capture_from_row(metadata, row["wire"])
                result = decide(proposed, receipt)
                ttl_millis = (result.ttl or 0) * 1000
                kind = kind_from_verdict(result.status, result.ttl)
                views[family] = FamilyView(kind, captured=row["captured"],
                                           expires=row["captured"] + ttl_millis,
                                           addresses=tuple(result.addresses), reason=result.reason)
                families[family] = {
                    "observation": row["id"],
                    "captured": to_wire_time(row["captured"]),
                    "status": result.status,
                    "reason": result.reason,
                    "route": result.route,
                    "addresses": list(result.addresses),
                    "ttl": result.ttl,
                }
            verdict = classify_group(group, views["A"], views["AAAA"])
            entry = {
                "site": site.id, "group": group.id, "name": group.name,
                "state": verdict["state"], "reason": verdict["reason"],
                "access": verdict["access"], "combo": verdict["combo"],
                "combo_ids": verdict["combo_ids"],
                "waiting_for": verdict["waiting_for"],
                "invalid_families": verdict["invalid_families"],
                "matches": verdict["matches"], "families": families,
            }
            if verdict["interval"]:
                entry["interval"] = {
                    "from": to_wire_time(verdict["interval"]["from_millis"]),
                    "until": to_wire_time(verdict["interval"]["until_millis"]),
                }
            else:
                entry["interval"] = None
            report.append(entry)
    return report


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
    groups = group_report(proposed, query[:maximum], capture_from_row)
    return {"old_policy": historical.id if historical else None, "candidate": proposed.id,
            "scope_limit": maximum, "limited": len(query) > maximum, "affected": affected,
            "without_recent_evidence": sorted(missing), "checked": len(examples), "groups": groups}
