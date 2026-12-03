from base64 import b64encode
from ipaddress import ip_address
import struct

OWNER = "tickets.events.test"
PLAYER = "player.events.test"
EDGE = "box.distribution.test"
NORTH = "cultural-center"
SOUTH = "driver-lounge"
INIT = "2026-12-02T01:00:00.000Z"
NOW = "2026-12-04T01:00:00.000Z"

# 双栈成组演示：NORTH 场站为同一服务名登记两条获准线路组合。
DUAL_GROUP = "ticket-dual"
LEGACY_COMBO = "legacy-line"
NEW_COMBO = "new-line"
LEGACY_A = "192.0.2.41"          # 落在 legacy-line 的 A 侧 192.0.2.0/25
LEGACY_AAAA = "2001:db8::41"     # 落在 legacy-line 的 AAAA 侧 2001:db8::/48
NEW_A = "192.0.2.200"            # 落在 new-line 的 A 侧 192.0.2.128/25
NEW_AAAA = "2001:db8:1::7"      # 落在 new-line 的 AAAA 侧 2001:db8:1::/48
BAD_AAAA = "2001:db9::9"         # 超出规则 2001:db8::/32，属不合规 IPv6


def at(seconds, day=3):
    return f"2026-12-{day:02}T01:{seconds // 60:02}:{seconds % 60:02}.000Z"


def label_bytes(value):
    return b"".join(bytes([len(text)]) + text.encode("ascii") for text in value.split(".")) + b"\x00"


def rr(owner, kind, ttl, value):
    body = value if isinstance(value, bytes) else (
        label_bytes(value) if kind == 5 else ip_address(value).packed)
    encoded = owner if isinstance(owner, bytes) else label_bytes(owner)
    return encoded + struct.pack("!HHIH", kind, 1, ttl, len(body)) + body


def authority(owner="events.test", ttl=35, minimum=10):
    body = (label_bytes("ns.events.test") + label_bytes("mail.events.test")
            + struct.pack("!IIIII", 1, 600, 20, 720, minimum))
    return rr(owner, 6, ttl, body)


def packet(host=OWNER, kind="A", token=2041, flags=0x8180, answers=(), authorities=(), extras=()):
    header = struct.pack("!HHHHHH", token, flags, 1, len(answers), len(authorities), len(extras))
    question = label_bytes(host) + struct.pack("!HH", 1 if kind == "A" else 28, 1)
    return header + question + b"".join(answers + authorities + extras)


def answer(value="192.0.2.41", ttl=30, **opts):
    kind = 28 if ":" in value else 1
    return packet(answers=(rr(b"\xc0\x0c", kind, ttl, value),), **opts)


def aliases(address="192.0.2.52", ttl=20):
    return packet(answers=(rr(OWNER, 5, ttl, EDGE), rr(EDGE, 1, 40, address)))


def probe(identifier, captured=None, message=None, **opts):
    result = {"id": identifier, "site": NORTH, "resolver": "onsite", "endpoint": "192.0.2.2",
              "transport": "udp", "observed_at": captured or at(0), "token": 2041,
              "question": {"name": OWNER, "type": "A"}, "event": "reply"}
    result.update(opts)
    if result["event"] == "reply":
        result["message"] = b64encode(message if message is not None else answer()).decode()
    return result


def policy(id="winter", since=INIT):
    def site(place, permitted):
        return {"id": place, "resolvers": [
            {"id": "onsite", "endpoints": ["192.0.2.2"], "transports": ["udp", "tcp"]},
            {"id": "secure", "endpoints": ["198.51.100.8"], "transports": ["dot"], "tls_name": "secure.events.test"}
        ], "rules": [
            {"id": "festival", "suffix": "events.test", "resolvers": ["onsite", "secure"],
             "aliases": ["distribution.test"], "addresses": permitted,
             "max_aliases": 4, "ttl_ceiling": 45, "negative_ceiling": 15}
        ]}
    return {"id": id, "since": since,
            "sites": [site(NORTH, ["192.0.2.0/24", "2001:db8::/32"]), site(SOUTH, ["198.51.100.0/24"])]}


def lookup(site=NORTH, seconds=1, host=OWNER, kind="A", day=3):
    return {"site": site, "reference": at(seconds, day), "items": [{"name": host, "type": kind}]}


def query(from_second=0, until=59, **extras):
    return {"from": at(from_second), "until": at(until), **extras}


def dual_policy(id="dual-winter", since=INIT, *, combos=None):
    """在标准合成政策的 NORTH 场站上登记双栈成组要求。

    默认两条组合把旧 IPv4/旧 IPv6 与新 IPv4/新 IPv6 分别配对，
    两侧网段都包含在规则已许可的 192.0.2.0/24 与 2001:db8::/32 内，
    因而“各自合规但跨组合”也能被成组核对识别。
    """
    document = policy(id=id, since=since)
    north = document["sites"][0]
    # 成组演示需要跨分钟观察共同有效期，放宽该规则的 TTL 上限；
    # 报文 TTL 仍会被 min(记录 TTL, ttl_ceiling) 约束。
    north["rules"][0]["ttl_ceiling"] = 3600
    north["rules"][0]["negative_ceiling"] = 60
    north["groups"] = [{
        "id": DUAL_GROUP,
        "name": OWNER,
        "combos": combos if combos is not None else [
            {"id": LEGACY_COMBO,
             "a_addresses": ["192.0.2.0/25"],
             "aaaa_addresses": ["2001:db8::/48"]},
            {"id": NEW_COMBO,
             "a_addresses": ["192.0.2.128/25"],
             "aaaa_addresses": ["2001:db8:1::/48"]},
        ],
    }]
    return document


def aaaa_probe(identifier, address=NEW_AAAA, captured=None, ttl=300, **opts):
    """构造一条 AAAA 合成观察（默认走 NORTH/onsite 的 UDP）。"""
    return probe(identifier, captured=captured or at(2),
                 message=answer(address, kind="AAAA", ttl=ttl),
                 question={"name": OWNER, "type": "AAAA"}, **opts)


def group_lookup(seconds=3, day=3, *, group=DUAL_GROUP, by_name=False, site=NORTH):
    selector = {"name": OWNER} if by_name else {"group": group}
    return {"site": site, "reference": at(seconds, day), "items": [selector]}
