from dataclasses import asdict, dataclass

from reel_dns.policy.catalog import check_peer
from reel_dns.protocol.message import parse
from reel_dns.values import Problem, address, matches_suffix, require

RETAINABLE = ("answer", "nxdomain", "nodata")


@dataclass(frozen=True)
class Verdict:
    status: str
    reason: str
    route: str | None = None
    addresses: tuple = ()
    aliases: tuple = ()
    ttl: int | None = None
    authoritative_zone: str | None = None

    def as_json(self):
        raw = asdict(self)
        raw["addresses"] = list(self.addresses)
        raw["aliases"] = list(self.aliases)
        return raw


def terminal(message, question, rule):
    answers = {}
    for record in message.records:
        if record.section == "answer":
            require(record.variant in ("A", "AAAA", "CNAME"),
                    "unrelated_answer_type", "回答区包含未声明类型")
            answers.setdefault(record.owner, []).append(record)
    host = question.owner
    used_names = set()
    aliases = []
    limits = [rule.ttl_ceiling]
    while host in answers:
        require(host not in used_names, "alias_cycle", "检测到别名循环")
        used_names.add(host)
        selected = answers[host]
        links = [item for item in selected if item.variant == "CNAME"]
        if not links:
            require(all(item.variant == question.variant for item in selected),
                    "wrong_answer_family", "回答地址与请求类型不符")
            require(used_names == set(answers), "unrelated_answer", "回答区含无关记录")
            values = []
            for item in selected:
                ip = address(item.value)
                require(any(ip in net for net in rule.addresses),
                        "address_outside_policy", "响应地址不在许可网段")
                values.append(item.value)
                limits.append(item.ttl)
            return host, tuple(sorted(set(values))), tuple(aliases), min(limits)
        require(len(links) == len(selected) and len({item.value for item in links}) == 1,
                "conflicting_alias", "别名记录与其他落点冲突")
        target = links[0].value
        require(len(aliases) < rule.max_aliases, "alias_depth", "别名层级超限")
        require(any(matches_suffix(target, suffix) for suffix in rule.alias_suffixes)
                or matches_suffix(target, rule.suffix), "alias_outside_policy", "别名超出域名范围")
        aliases.append(target)
        limits.extend(item.ttl for item in links)
        host = target
    require(used_names == set(answers), "unrelated_answer", "回答区含无关记录")
    return host, (), tuple(aliases), min(limits)


def negative_proof(records, host, ttl, policy):
    proof = [item for item in records if item.section == "authority" and item.variant == "SOA"
             and matches_suffix(host, item.owner)]
    if not proof:
        return None, 0
    width = max(len(item.owner.split(".")) for item in proof)
    candidates = [item for item in proof if len(item.owner.split(".")) == width]
    require(len(candidates) == 1, "conflicting_negative_proof", "否定响应有冲突的 SOA")
    source = candidates[0]
    return source.owner, min(ttl, source.ttl, source.value["minimum"], policy.negative_ceiling)


def decide(catalog, receipt):
    site = catalog.sites.get(receipt.site)
    if site is None:
        return Verdict("denied", "site_not_allowed")
    rule = site.route(receipt.question.owner)
    if rule is None:
        return Verdict("denied", "name_not_allowed")
    peer_problem = check_peer(site, rule, receipt)
    if peer_problem:
        return Verdict("denied", peer_problem, rule.id)
    if receipt.wire is None:
        return Verdict("unavailable", "observation_timeout", rule.id)
    try:
        message = parse(receipt.wire, receipt.question)
        require(message.transaction == receipt.token, "transaction_mismatch", "响应事务号不一致")
        if message.truncated:
            return Verdict("incomplete", "reply_truncated", rule.id)
        if message.rcode not in (0, 3):
            return Verdict("unavailable", "resolver_returned_" + str(message.rcode), rule.id)
        host, addresses, aliases, ttl = terminal(message, receipt.question, rule)
        if addresses:
            require(message.rcode == 0, "conflicting_positive_code", "回答内容与返回码冲突")
            return Verdict("answer", "compliant_answer", rule.id, addresses, aliases, ttl)
        status = "nxdomain" if message.rcode == 3 else "nodata"
        zone, lifetime = negative_proof(message.records, host, ttl, rule)
        if zone is None:
            return Verdict("incomplete", "negative_unproved", rule.id, (), aliases)
        return Verdict(status, "compliant_negative", rule.id, (), aliases, lifetime, zone)
    except Problem as error:
        return Verdict("denied", error.code, rule.id)
