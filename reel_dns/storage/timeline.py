from reel_dns.storage import policies
from reel_dns.values import decode, handle, integer, name, one_of, require, shape, timestamp, to_wire_time


APPLIED = ("stored", "shorter_lifetime", "withdrawn", "same_time_conflict")


def boundaries(raw):
    shape(raw, ("site", "name", "type", "from", "until"), ("limit",))
    first = timestamp(raw["from"])
    last = timestamp(raw["until"])
    require(last > first and last - first <= 86400 * 1000,
            "timeline_window", "时间线区间最多一日")
    return (handle(raw["site"]), name(raw["name"]), one_of(raw["type"], ("A", "AAAA"))), first, last, integer(
        raw.get("limit", 250), 1, 500)


def sources(db, scope, last, maximum):
    rows = db.all("""SELECT * FROM observations WHERE site=? AND owner=? AND variant=?
                      AND captured<=? AND action IN ('stored','shorter_lifetime','withdrawn','same_time_conflict')
                      ORDER BY captured,rowid LIMIT ?""", *scope, last, maximum + 1)
    require(len(rows) <= maximum, "timeline_capacity", "该查询的有效变动超过上限")
    events = []
    for row in rows:
        verdict = decode(row["decision"])
        if row["action"] == "same_time_conflict":
            status, end = "conflict", None
        elif row["action"] == "withdrawn":
            status, end = "withdrawn", None
        else:
            status, end = "usable", row["captured"] + verdict["ttl"] * 1000
        events.append({
            "observation": row["id"], "policy": row["policy_id"], "observed": row["captured"],
            "expires": end, "state": status, "value": verdict["status"]
        })
    return events


def interval(transition, first, last, policy):
    state = {"policy": policy, "state": "missing"}
    if transition:
        state = {"policy": policy, "state": transition["state"], "observation": transition["observation"],
                 "value": transition["value"]}
        if transition["expires"] is not None:
            state["expires"] = to_wire_time(transition["expires"])
            if transition["expires"] <= first:
                state["state"] = "expired"
    return {"from": to_wire_time(first), "until": to_wire_time(last), **state}


def reconstruct(db, raw):
    scope, first, last, maximum = boundaries(raw)
    events = sources(db, scope, last, maximum)
    policies_in_scope = db.all("SELECT id,starts FROM policy_sets WHERE starts>? AND starts<? ORDER BY starts", first, last)
    anchor = policies.current(db, first)
    sequence = [(first, anchor.id if anchor else None)] + [(row["starts"], row["id"]) for row in policies_in_scope]
    results = []
    for index, (start, policy_id) in enumerate(sequence):
        end = sequence[index + 1][0] if index + 1 < len(sequence) else last
        scoped = [event for event in events if event["policy"] == policy_id and event["observed"] < end]
        points = {start, end}
        points |= {event["observed"] for event in scoped if start < event["observed"] < end}
        points |= {event["expires"] for event in scoped if event["expires"] is not None and start < event["expires"] < end}
        points = sorted(points)
        for lower, upper in zip(points, points[1:]):
            selected = next((event for event in reversed(scoped) if event["observed"] <= lower), None)
            window = interval(selected, lower, upper, policy_id)
            if results:
                former = {key: val for key, val in results[-1].items() if key not in ("from", "until")}
                latest = {key: val for key, val in window.items() if key not in ("from", "until")}
                if former == latest and results[-1]["until"] == window["from"]:
                    results[-1]["until"] = window["until"]
                    continue
            results.append(window)
    return {"site": scope[0], "name": scope[1], "type": scope[2], "intervals": results}
