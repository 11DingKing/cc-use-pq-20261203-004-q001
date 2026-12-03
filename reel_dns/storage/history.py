from reel_dns.values import decode, encode, fingerprint, hash_id, integer, require

SEED = "0" * 64


def signed_payload(seq, predecessor, event):
    return {"seq": seq, "predecessor": predecessor, "entry": event}


def append(db, event):
    last = db.first("SELECT seq,fingerprint FROM logs ORDER BY seq DESC LIMIT 1")
    seq, previous = (last["seq"] + 1, last["fingerprint"]) if last else (1, SEED)
    body = signed_payload(seq, previous, event)
    digest = fingerprint(body)
    db.execute("INSERT INTO logs VALUES (?,?,?,?)", seq, previous, digest, encode(event))
    return {**body, "fingerprint": digest}


def page(db, *, after=0, limit=25, anchor=None):
    integer(after, 0, 2**63 - 102)
    integer(limit, 1, 100)
    previous = SEED
    if after:
        indexed = db.first("SELECT fingerprint FROM logs WHERE seq=?", after)
        require(indexed, "missing_cursor", "该游标不存在")
        previous = indexed["fingerprint"]
    if anchor is not None:
        require(hash_id(anchor) == previous, "wrong_anchor", "历史锚点不一致")
    rows = db.all("SELECT * FROM logs WHERE seq>? ORDER BY seq LIMIT ?", after, limit + 1)
    selected, extra = rows[:limit], len(rows) > limit
    findings = []
    output = []
    current = after
    for row in selected:
        current += 1
        entry = signed_payload(row["seq"], row["predecessor"], decode(row["body"]))
        if row["seq"] != current or row["predecessor"] != previous or fingerprint(entry) != row["fingerprint"]:
            findings.append({"seq": row["seq"], "cause": "event_binding"})
        previous, current = row["fingerprint"], row["seq"]
        output.append({**entry, "fingerprint": previous})
    cursor = {"after": current, "anchor": previous}
    return {"events": output, "issues": findings, "checkpoint": cursor, "next": cursor if extra else None}
