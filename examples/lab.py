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
