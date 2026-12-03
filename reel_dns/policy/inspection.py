from reel_dns.policy.catalog import load
from reel_dns.policy.review import binding
from reel_dns.values import handle, name, require, sequence, shape, unique


def scopes(raw):
    shape(raw, ("selectors", "before", "after"))
    sides = load(raw["before"]), load(raw["after"])
    items = []
    for entry in sequence(raw["selectors"], 1, 300):
        shape(entry, ("site", "name"))
        items.append((handle(entry["site"]), name(entry["name"])))
    return sides, unique(items)


def change(before, after):
    if before == after:
        return "identical"
    if before["route"] is None:
        return "added"
    if after["route"] is None:
        return "removed"
    if before["route"] != after["route"]:
        return "scope_reassigned"
    return "permissions_changed"


def permission_diff(raw):
    (before, after), keys = scopes(raw)
    require(after.millis > before.millis, "policy_time_order", "候选政策应在旧版之后生效")
    records = []
    for site, domain in keys:
        initial = binding(before.sites.get(site), domain)
        candidate = binding(after.sites.get(site), domain)
        transition = change(initial, candidate)
        fields = sorted(key for key in initial.keys() | candidate.keys() if initial.get(key) != candidate.get(key))
        records.append({"site": site, "name": domain, "transition": transition, "fields": fields,
                        "before": initial, "after": candidate})
    return {"before": before.digest, "after": after.digest, "results": records}
