from dataclasses import dataclass
import base64
import binascii
import hashlib

from reel_dns.protocol.message import QUERY_TYPES, Question
from reel_dns.values import address, handle, integer, name, one_of, require, shape, timestamp


@dataclass(frozen=True)
class Capture:
    id: str
    site: str
    resolver: str
    endpoint: object
    transport: str
    tls_name: str | None
    tls_verified: bool
    millis: int
    time: str
    token: int
    question: Question
    wire: bytes | None
    document: dict


def payload(raw):
    require(isinstance(raw, str) and 0 < len(raw) <= 5464, "payload_size", "报文字节超限")
    try:
        result = base64.b64decode(raw, validate=True)
    except binascii.Error:
        require(False, "invalid_base64", "报文需标准 Base64")
    require(base64.b64encode(result).decode("ascii") == raw, "invalid_base64", "报文需规范化 Base64")
    return result


def capture(raw):
    shape(raw, ("id", "site", "resolver", "endpoint", "transport", "observed_at",
                "token", "question", "event"), ("message", "tls"))
    question = shape(raw["question"], ("name", "type"))
    issue = Question(name(question["name"]), one_of(question["type"], QUERY_TYPES))
    tls = raw.get("tls")
    transport = one_of(raw["transport"], ("udp", "tcp", "dot"))
    require((transport == "dot") == (tls is not None), "tls_metadata_required", "加密连接需要 TLS 证据")
    tls_name = None
    verified = False
    if tls is not None:
        shape(tls, ("name", "verified"))
        require(type(tls["verified"]) is bool, "invalid_tls_status", "TLS 核验状态应为布尔值")
        tls_name, verified = name(tls["name"]), tls["verified"]
    event = one_of(raw["event"], ("reply", "timeout"))
    require((event == "reply") == ("message" in raw), "message_unexpected", "只有收到回复时才应提供报文")
    wire = payload(raw["message"]) if event == "reply" else None
    millis = timestamp(raw["observed_at"])
    doc = {
        "id": handle(raw["id"]),
        "site": handle(raw["site"]),
        "resolver": handle(raw["resolver"]),
        "endpoint": str(address(raw["endpoint"])),
        "transport": transport,
        "observed_at": raw["observed_at"],
        "token": integer(raw["token"], 0, 65535),
        "question": {"name": issue.owner, "type": issue.variant},
        "event": event,
        "wire_sha256": hashlib.sha256(wire).hexdigest() if wire is not None else None,
        "tls": {"name": tls_name, "verified": verified} if tls_name is not None else None,
    }
    return Capture(doc["id"], doc["site"], doc["resolver"], address(doc["endpoint"]),
                   transport, tls_name, verified, millis, doc["observed_at"], doc["token"], issue, wire, doc)
