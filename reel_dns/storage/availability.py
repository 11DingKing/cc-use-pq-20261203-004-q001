from collections import Counter

from reel_dns.storage import advice, policies
from reel_dns.values import handle, name, one_of, require, sequence, shape, timestamp, unique


def item(raw):
    shape(raw, ("name", "type"))
    return name(raw["name"]), one_of(raw["type"], ("A", "AAAA"))


def classification(guidance):
    if guidance["state"] != "usable":
        return guidance["state"]
    return "positive" if guidance["value"]["status"] == "answer" else "negative"


def compare(db, raw):
    shape(raw, ("sites", "questions", "reference"))
    sites = unique(handle(place) for place in sequence(raw["sites"], 2, 20))
    questions = unique(item(value) for value in sequence(raw["questions"], 1, 50))
    require(len(sites) * len(questions) <= 500, "matrix_limit", "对比范围过大")
    moment = timestamp(raw["reference"])
    policy = policies.current(db, moment)
    result = []
    for owner, variant in questions:
        cells = []
        destinations = set()
        presence = Counter()
        for site in sites:
            if policy and site not in policy.sites:
                hit = {"state": "unknown_site", "policy": policy.id}
            else:
                hit = advice.evaluate(db, (site, owner, variant), policy, moment)
            status = classification(hit)
            presence[status] += 1
            sanitized = {key: val for key, val in hit.items() if key != "value"}
            if status == "positive":
                targets = tuple(hit["value"]["addresses"])
                destinations.add(targets)
                sanitized["addresses"] = list(targets)
            cells.append({"site": site, **sanitized, "availability": status})
        result.append({"name": owner, "type": variant, "status_counts": dict(presence),
                       "divergent_positive": len(destinations) > 1, "sites": cells})
    return {"reference": raw["reference"], "policy": policy.id if policy else None, "results": result}
