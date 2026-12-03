from dataclasses import dataclass

from reel_dns.policy.groups import build_group, serialize_group
from reel_dns.values import (
    address, fingerprint, handle, integer, matches_suffix, name, network,
    one_of, require, sequence, shape, timestamp, unique,
)

TRANSPORTS = ("udp", "tcp", "dot")


@dataclass(frozen=True)
class Resolver:
    id: str
    endpoints: tuple
    transports: tuple
    tls_name: str | None


@dataclass(frozen=True)
class Rule:
    id: str
    suffix: str
    resolvers: tuple
    alias_suffixes: tuple
    addresses: tuple
    max_aliases: int
    ttl_ceiling: int
    negative_ceiling: int


@dataclass(frozen=True)
class Site:
    id: str
    resolvers: dict
    rules: tuple
    groups: tuple = ()

    def route(self, owner):
        return next((rule for rule in self.rules if matches_suffix(owner, rule.suffix)), None)

    def group(self, owner):
        return next((group for group in self.groups if group.name == owner), None)


@dataclass(frozen=True)
class Catalog:
    id: str
    since: str
    millis: int
    sites: dict
    document: dict
    digest: str


def build_resolver(raw):
    shape(raw, ("id", "endpoints", "transports"), ("tls_name",))
    endpoints = unique(address(item) for item in sequence(raw["endpoints"], 1, 8))
    transports = unique(one_of(item, TRANSPORTS) for item in sequence(raw["transports"], 1, 3))
    tls_name = name(raw["tls_name"]) if "tls_name" in raw else None
    require(("dot" in transports) == bool(tls_name),
            "tls_binding_required", "加密解析器需要登记证书名称")
    return Resolver(handle(raw["id"]), tuple(sorted(endpoints, key=str)), tuple(sorted(transports)), tls_name)


def build_rule(raw, peers):
    shape(raw, ("id", "suffix", "resolvers", "aliases", "addresses", "max_aliases",
                "ttl_ceiling", "negative_ceiling"))
    alias_suffixes = unique(name(item) for item in sequence(raw["aliases"], 0, 24))
    addresses = unique(network(item) for item in sequence(raw["addresses"], 1, 24))
    resolver_ids = unique(handle(item) for item in sequence(raw["resolvers"], 1, 8))
    require(all(key in peers for key in resolver_ids), "unknown_resolver", "规则引用未登记的解析器")
    ttl = integer(raw["ttl_ceiling"], 1, 86400)
    negative = integer(raw["negative_ceiling"], 0, ttl)
    return Rule(
        id=handle(raw["id"]),
        suffix=name(raw["suffix"]),
        resolvers=tuple(sorted(resolver_ids)),
        alias_suffixes=tuple(sorted(alias_suffixes)),
        addresses=tuple(sorted(addresses, key=str)),
        max_aliases=integer(raw["max_aliases"], 0, 12),
        ttl_ceiling=ttl,
        negative_ceiling=negative,
    )


def build_site(raw):
    shape(raw, ("id", "resolvers", "rules"), ("groups", "dual_stack", "dual_groups"))
    resolvers = unique((build_resolver(item) for item in sequence(raw["resolvers"], 1, 24)),
                       key=lambda peer: peer.id)
    rules_by_id = unique((build_rule(item, resolvers) for item in sequence(raw["rules"], 1, 100)),
                         key=lambda rule: rule.id)
    unique(rules_by_id.values(), key=lambda item: item.suffix)
    group_raw = raw.get("groups")
    if group_raw is None:
        group_raw = raw.get("dual_stack", raw.get("dual_groups", []))
    groups_by_id = unique((build_group(item) for item in sequence(group_raw, 0, 50)),
                          key=lambda group: group.id)
    require(len({group.name for group in groups_by_id.values()}) == len(groups_by_id),
            "duplicate_group_name", "同一场站内的双栈服务名称重复")
    groups = tuple(sorted(groups_by_id.values(), key=lambda group: group.id))
    precedence = sorted(rules_by_id.values(), key=lambda rule: (-len(rule.suffix.split(".")), rule.suffix))
    return Site(handle(raw["id"]), resolvers, tuple(precedence), groups)


def serialize_resolver(peer):
    doc = {"id": peer.id,
           "endpoints": [str(ip) for ip in peer.endpoints],
           "transports": list(peer.transports)}
    if peer.tls_name is not None:
        doc["tls_name"] = peer.tls_name
    return doc


def serialize_rule(rule):
    return {"id": rule.id, "suffix": rule.suffix, "resolvers": list(rule.resolvers),
            "aliases": list(rule.alias_suffixes), "addresses": [str(net) for net in rule.addresses],
            "max_aliases": rule.max_aliases, "ttl_ceiling": rule.ttl_ceiling,
            "negative_ceiling": rule.negative_ceiling}


def serialize_site(site):
    return {"id": site.id, "resolvers": [serialize_resolver(site.resolvers[i]) for i in sorted(site.resolvers)],
            "rules": [serialize_rule(rule) for rule in sorted(site.rules, key=lambda item: item.id)],
            "groups": [serialize_group(group) for group in sorted(site.groups, key=lambda item: item.id)]}


def load(raw):
    shape(raw, ("id", "since", "sites"))
    identifier = handle(raw["id"])
    millis = timestamp(raw["since"])
    sites = unique((build_site(item) for item in sequence(raw["sites"], 1, 100)),
                   key=lambda site: site.id)
    document = {"id": identifier, "since": raw["since"], "sites": [serialize_site(sites[i]) for i in sorted(sites)]}
    return Catalog(identifier, raw["since"], millis, sites, document, fingerprint(document))


def check_peer(site, policy, receipt):
    peer = site.resolvers.get(receipt.resolver)
    if peer is None or receipt.resolver not in policy.resolvers:
        return "resolver_not_allowed"
    if receipt.endpoint not in peer.endpoints:
        return "resolver_address_mismatch"
    if receipt.transport not in peer.transports:
        return "transport_not_allowed"
    if receipt.transport == "dot" and (not receipt.tls_verified or receipt.tls_name != peer.tls_name):
        return "tls_evidence_mismatch"
    return None
