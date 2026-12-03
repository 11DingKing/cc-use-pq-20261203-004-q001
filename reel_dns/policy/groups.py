"""按场站登记的双栈成组要求。

一个 :class:`StackGroup` 描述同一个服务名称上的 A/AAAA 组合要求；
每个 :class:`Combo` 是一次获准的线路配置，同时登记 A 侧与 AAAA 侧的
地址网段。两份回答只有落在同一个 combo 的两侧范围里，才算组成同一组。
跨场站、跨组或跨 combo 的同名回答不得拼接。
"""
from dataclasses import dataclass
import ipaddress

from reel_dns.values import (
    handle, name, network, require, sequence, shape, unique,
)

FAMILIES = ("A", "AAAA")

# 族侧证据的归一状态。
SIDE_POSITIVE = "positive"        # 有合规地址且在有效期内
SIDE_NEGATIVE = "negative"        # 合规否定（NXDOMAIN/NODATA），没有地址
SIDE_MISSING = "missing"          # 该族从无缓存依据
SIDE_EXPIRED = "expired"          # 依据已过共同参考时刻
SIDE_REJECTED = "rejected"        # 最新证据被政策拒绝
SIDE_CONFLICT = "conflict"        # 同刻相互冲突
SIDE_NOT_YET = "not_yet"          # 证据采集时间晚于参考时刻
SIDE_UNAVAILABLE = "unavailable"  # 超时/截断等不成依据的观察

# 成组结论状态（值班员可见的三类后果加接入结论）。
GROUP_CONFIRMED = "confirmed"                    # 两类证据同组且区间相交
GROUP_WAITING = "waiting"                        # 等待另一族可用证据
GROUP_MISMATCH = "combination_mismatch"          # 组合不适用
GROUP_INVALID = "evidence_invalid"               # 某一类证据无效
GROUP_UNREGISTERED = "unregistered"              # 场站未登记该组
GROUP_NO_POLICY = "policy_missing"               # 参考时刻无政策


@dataclass(frozen=True)
class Combo:
    id: str
    a_addresses: tuple
    aaaa_addresses: tuple


@dataclass(frozen=True)
class StackGroup:
    id: str
    name: str
    combos: tuple


@dataclass(frozen=True)
class FamilyView:
    """分类器输入：一族证据在某一参考时刻的归一形态。"""
    kind: str
    captured: int | None = None
    expires: int | None = None
    addresses: tuple = ()
    reason: str | None = None


def build_combo(raw):
    shape(raw, ("id",), ("a_addresses", "aaaa_addresses", "a", "aaaa", "ipv4", "ipv6"))
    identifier = handle(raw["id"])
    a_raw = raw.get("a_addresses")
    if a_raw is None:
        a_raw = raw.get("a", raw.get("ipv4"))
    aaaa_raw = raw.get("aaaa_addresses")
    if aaaa_raw is None:
        aaaa_raw = raw.get("aaaa", raw.get("ipv6"))
    require(isinstance(a_raw, list) and isinstance(aaaa_raw, list),
            "group_combo_scopes", "获准组合需要同时登记 A 与 AAAA 两侧网段")
    a_nets = unique(network(item) for item in sequence(a_raw, 1, 24))
    aaaa_nets = unique(network(item) for item in sequence(aaaa_raw, 1, 24))
    require(all(item.version == 4 for item in a_nets),
            "group_family_mismatch", "A 侧组合网段必须是 IPv4")
    require(all(item.version == 6 for item in aaaa_nets),
            "group_family_mismatch", "AAAA 侧组合网段必须是 IPv6")
    return Combo(identifier, tuple(sorted(a_nets, key=str)),
                 tuple(sorted(aaaa_nets, key=str)))


def build_group(raw):
    shape(raw, ("id", "name", "combos"))
    identifier = handle(raw["id"])
    host = name(raw["name"])
    combos = unique((build_combo(item) for item in sequence(raw["combos"], 1, 24)),
                    key=lambda combo: combo.id)
    return StackGroup(identifier, host, tuple(sorted(combos.values(), key=lambda combo: combo.id)))


def serialize_combo(combo):
    return {"id": combo.id,
            "a_addresses": [str(item) for item in combo.a_addresses],
            "aaaa_addresses": [str(item) for item in combo.aaaa_addresses]}


def serialize_group(group):
    return {"id": group.id, "name": group.name,
            "combos": [serialize_combo(combo) for combo in sorted(group.combos, key=lambda item: item.id)]}


def side_combo_hits(group, family, addresses):
    """返回该族的全部地址都落在其侧网段内的 combo 编号。"""
    if not addresses:
        return []
    try:
        ips = [ipaddress.ip_address(value) for value in addresses]
    except ValueError:
        return []
    hits = []
    for combo in group.combos:
        networks = combo.a_addresses if family == "A" else combo.aaaa_addresses
        if all(any(ip in net for net in networks) for ip in ips):
            hits.append(combo.id)
    return hits


def _interval(start, end):
    if start is None or end is None:
        return None
    return {"from_millis": start, "until_millis": end}


def classify_group(group, a, aaaa):
    """把两族归一证据合成一份成组结论。

    判定优先级：明确无效证据 > 合规否定（无地址）> 双侧正证据配对 > 等待。
    区间取两族有效期的交集 ``[max(captured), min(expires))``。
    """
    sides = {"A": a, "AAAA": aaaa}
    result = {
        "state": GROUP_WAITING, "reason": "families_pending",
        "combo": None, "combo_ids": [], "interval": None,
        "waiting_for": [], "invalid_families": [],
        "matches": {"A": [], "AAAA": []},
        "access": "pending",
    }

    invalid = [family for family, side in sides.items()
               if side.kind in (SIDE_REJECTED, SIDE_CONFLICT)]
    if invalid:
        result.update(state=GROUP_INVALID, reason="family_evidence_invalid",
                      invalid_families=invalid, access="refused")
        return result

    negative = [family for family, side in sides.items() if side.kind == SIDE_NEGATIVE]
    if negative:
        result.update(state=GROUP_MISMATCH, reason="family_without_addresses",
                      access="refused")
        return result

    if a.kind == SIDE_POSITIVE and aaaa.kind == SIDE_POSITIVE:
        hits_a = side_combo_hits(group, "A", a.addresses)
        hits_aaaa = side_combo_hits(group, "AAAA", aaaa.addresses)
        result["matches"] = {"A": hits_a, "AAAA": hits_aaaa}
        joint = [combo_id for combo_id in hits_a if combo_id in hits_aaaa]
        if not joint:
            result.update(state=GROUP_MISMATCH, reason="no_approved_combo", access="refused")
            return result
        start = max(a.captured or 0, aaaa.captured or 0)
        end = min(a.expires or 0, aaaa.expires or 0)
        interval = _interval(start, end)
        result["combo_ids"] = joint
        result["combo"] = joint[0] if len(joint) == 1 else None
        result["interval"] = interval
        if end <= start:
            result.update(state=GROUP_WAITING, reason="common_interval_empty",
                          waiting_for=["A", "AAAA"], access="pending")
            return result
        result.update(state=GROUP_CONFIRMED, reason="same_approved_combo", access="granted")
        return result

    pending_reason = {
        SIDE_MISSING: "family_absent",
        SIDE_EXPIRED: "family_expired",
        SIDE_NOT_YET: "family_not_yet",
        SIDE_UNAVAILABLE: "family_unavailable",
    }
    waiting_for = [family for family, side in sides.items() if side.kind != SIDE_POSITIVE]
    result["waiting_for"] = waiting_for
    reasons = [pending_reason.get(sides[family].kind, "family_pending") for family in waiting_for]
    result["reason"] = reasons[0] if len(reasons) == 1 else "families_pending"
    result["access"] = "pending"
    return result


def kind_from_verdict(status, ttl):
    """审查重算时按 Verdict 形态映射族侧状态，与采集投影口径一致。"""
    if status == "answer":
        return SIDE_POSITIVE if ttl else SIDE_EXPIRED
    if status in ("nxdomain", "nodata"):
        return SIDE_NEGATIVE if ttl else SIDE_EXPIRED
    if status == "denied":
        return SIDE_REJECTED
    return SIDE_UNAVAILABLE
