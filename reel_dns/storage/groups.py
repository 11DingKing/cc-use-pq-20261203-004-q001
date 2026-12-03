"""成组确认的查询投影。

族级依据仍然来自 ``advice`` 缓存投影（按场站、域名、A/AAAA、政策版本），
本模块只在其上做两组证据的配对与共同有效期计算，不另建缓存：
单栈客户端继续直接使用 ``lookup`` 的族级依据，成组结论不会覆盖它。
"""
from reel_dns.policy.groups import (
    FAMILIES, FamilyView, classify_group,
)
from reel_dns.values import (
    Problem, decode, handle, name, require, shape, timestamp, to_wire_time,
)


def normalize(raw):
    shape(raw, ("site", "reference", "items"), ("groups",))
    site = handle(raw["site"])
    at = timestamp(raw["reference"])
    entries = raw["items"] if "items" in raw else raw.get("groups")
    require(isinstance(entries, list) and 1 <= len(entries) <= 100,
            "scope_limit", "应提供一到一百个成组查询对象")
    normalized = []
    seen = set()
    for line in entries:
        if isinstance(line, str):
            line = {"group": line}
        require(isinstance(line, dict), "object_required", "查询对象需要 JSON 对象")
        unknown = set(line) - {"group", "name", "id"}
        require(not unknown, "unknown_fields", f"未知字段：{', '.join(sorted(unknown))}")
        selector = line.get("group", line.get("id"))
        host = line.get("name")
        require(selector is not None or host is not None,
                "group_selector_required", "成组查询需要 group 编号或服务 name")
        key = (selector, host)
        require(key not in seen, "duplicate_group_query", "同一清单内成组对象重复")
        seen.add(key)
        normalized.append({"group": handle(selector) if selector is not None else None,
                           "name": name(host) if host is not None else None})
    return site, at, normalized


def resolve_group(catalog, site_id, selector):
    site = catalog.sites.get(site_id)
    if site is None:
        return None, "site_not_registered"
    if selector["group"] is not None:
        group = next((item for item in site.groups if item.id == selector["group"]), None)
        if group is None:
            return None, "group_not_registered"
        if selector["name"] is not None and selector["name"] != group.name:
            raise Problem("group_name_mismatch", "group 编号与服务名称不对应")
        return group, None
    group = site.group(selector["name"])
    if group is None:
        return None, "group_not_registered"
    return group, None


def _source(meta):
    tls = meta.get("tls")
    return {"resolver": meta["resolver"], "endpoint": meta["endpoint"],
            "transport": meta["transport"],
            "tls": {"name": tls["name"], "verified": tls["verified"]} if tls else None}


def _family_row(db, site_id, host, family, policy_id):
    return db.first("""SELECT a.*, o.decision AS decision, o.meta AS meta
                       FROM advice AS a JOIN observations AS o ON o.id = a.observation_id
                       WHERE a.site=? AND a.owner=? AND a.variant=? AND a.policy_id=?""",
                    site_id, host, family, policy_id)


def _family_public(row, at):
    meta = decode(row["meta"])
    verdict = decode(row["decision"])
    base = {
        "state": None,
        "observation": row["observation_id"],
        "policy": row["policy_id"],
        "captured": to_wire_time(row["captured"]),
        "expires": to_wire_time(row["expires"]) if row["expires"] is not None else None,
        "status": verdict["status"],
        "reason": verdict["reason"],
        "route": verdict.get("route"),
        "addresses": list(verdict.get("addresses", ())),
        "aliases": list(verdict.get("aliases", ())),
        "source": _source(meta),
    }
    if row["captured"] > at:
        kind = "not_yet"
    elif row["state"] == "conflict":
        kind = "conflict"
    elif row["state"] == "withdrawn":
        if verdict["status"] == "denied":
            kind = "rejected"
        elif verdict["status"] in ("nxdomain", "nodata"):
            kind = "negative"
        elif verdict["status"] == "answer":
            kind = "expired"
        else:
            kind = "unavailable"
    elif row["state"] == "usable":
        if at >= row["expires"]:
            kind = "expired"
        elif verdict["status"] == "answer":
            kind = "positive"
        else:
            kind = "negative"
    else:
        kind = "unavailable"
    base["state"] = kind
    return kind, base


def evaluate(db, site_id, selector, catalog, at):
    if catalog is None:
        return {"site": site_id, "group": selector["group"], "name": selector["name"],
                "policy": None, "state": "policy_missing", "reason": "policy_not_active",
                "access": "pending", "combo": None, "combo_ids": [], "interval": None,
                "expires": None, "waiting_for": [], "invalid_families": [],
                "matches": {"A": [], "AAAA": []}, "families": {}}
    group, error = resolve_group(catalog, site_id, selector)
    if group is None:
        return {"site": site_id, "group": selector["group"], "name": selector["name"],
                "policy": catalog.id, "state": "unregistered", "reason": error,
                "access": "refused", "combo": None, "combo_ids": [], "interval": None,
                "expires": None, "waiting_for": [], "invalid_families": [],
                "matches": {"A": [], "AAAA": []}, "families": {}}
    families = {}
    views = {}
    for family in FAMILIES:
        row = _family_row(db, site_id, group.name, family, catalog.id)
        if row is None:
            families[family] = {"state": "missing"}
            views[family] = FamilyView("missing")
            continue
        kind, public = _family_public(row, at)
        families[family] = public
        views[family] = FamilyView(
            kind, captured=row["captured"], expires=row["expires"] or 0,
            addresses=tuple(decode(row["decision"]).get("addresses", ())),
            reason=decode(row["decision"]).get("reason"))
    verdict = classify_group(group, views["A"], views["AAAA"])
    item = {
        "site": site_id, "group": group.id, "name": group.name, "policy": catalog.id,
        "state": verdict["state"], "reason": verdict["reason"], "access": verdict["access"],
        "combo": verdict["combo"], "combo_ids": verdict["combo_ids"],
        "waiting_for": verdict["waiting_for"], "invalid_families": verdict["invalid_families"],
        "matches": verdict["matches"], "families": families,
    }
    if verdict["interval"]:
        item["interval"] = {
            "from": to_wire_time(verdict["interval"]["from_millis"]),
            "until": to_wire_time(verdict["interval"]["until_millis"]),
        }
        item["expires"] = item["interval"]["until"]
    else:
        item["interval"] = None
        item["expires"] = None
    return item


def inventory(db, raw):
    site, at, entries = normalize(raw)
    from reel_dns.storage.policies import current
    catalog = current(db, at)
    return {"site": site, "reference": to_wire_time(at), "policy": catalog.id if catalog else None,
            "items": [evaluate(db, site, entry, catalog, at) for entry in entries]}


# 供其他流程与外部调用使用的同义函数名。
group_lookup = inventory
evaluate_group = evaluate


def snapshot_for_ingest(db, receipt, catalog):
    """采集落账后，给出该观察所属服务组的当前成组状态（写入审查日志）。"""
    if catalog is None:
        return None
    site = catalog.sites.get(receipt.site)
    if site is None:
        return None
    group = site.group(receipt.question.owner)
    if group is None:
        return None
    item = evaluate(db, receipt.site, {"group": group.id, "name": group.name},
                    catalog, receipt.millis)
    return {"group": group.id, "state": item["state"], "reason": item["reason"],
            "access": item["access"], "combo": item["combo"], "expires": item["expires"]}
