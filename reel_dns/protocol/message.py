from dataclasses import dataclass
import ipaddress
import struct

from reel_dns.values import name, require

TYPES = {1: "A", 5: "CNAME", 6: "SOA", 28: "AAAA", 41: "OPT"}
QUERY_TYPES = {"A": 1, "AAAA": 28}


@dataclass(frozen=True)
class Question:
    owner: str
    variant: str


@dataclass(frozen=True)
class Record:
    owner: str
    variant: str
    ttl: int
    value: object
    section: str


@dataclass(frozen=True)
class Message:
    transaction: int
    rcode: int
    truncated: bool
    recursive: bool
    questions: tuple
    records: tuple


def wire_name(data, offset, limit=None, *, root=False):
    """读取完整域名和报文的下一偏移。"""
    stop = len(data) if limit is None else limit
    position = offset
    origin_end = None
    labels = []
    visited = set()
    width = 1
    while True:
        require(position < stop and position not in visited, "name_bounds", "DNS 名称超界或引用循环")
        visited.add(position)
        length = data[position]
        if length & 0xC0 == 0xC0:
            require(position + 1 < stop, "bad_pointer", "DNS 压缩指针不完整")
            target = (length & 0x3F) * 256 + data[position + 1]
            require(12 <= target < position, "bad_pointer", "DNS 压缩指针必须引用先前名称")
            if origin_end is None:
                origin_end = position + 2
            position, stop = target, position
            continue
        require(length <= 63 and position + 1 + length <= stop, "invalid_label", "DNS 标签越界")
        position += 1
        if length == 0:
            require(root or labels, "unexpected_root", "此处不接受 DNS 根名称")
            return (name(".".join(labels)) if labels else ""), origin_end or position
        raw = data[position:position + length]
        require(raw.isascii(), "invalid_label", "DNS 标签必须使用 ASCII")
        label = raw.decode("ascii")
        width += 1 + len(label)
        require(width <= 255, "oversize_name", "DNS 名称长度超限")
        require("." not in label, "invalid_label", "标签不能含句点")
        labels.append(name(label))
        position += length


def read_question(data, offset):
    owner, offset = wire_name(data, offset)
    require(offset + 4 <= len(data), "missing_question", "DNS 问题缺失类型或类")
    code, dns_class = struct.unpack_from("!HH", data, offset)
    require(code in QUERY_TYPES.values() and dns_class == 1, "unsupported_question", "仅核对 IN 类 A 或 AAAA")
    return Question(owner, TYPES[code]), offset + 4


def read_soa(data, offset, end):
    primary, after_primary = wire_name(data, offset, end)
    mailbox, after_mailbox = wire_name(data, after_primary, end)
    require(after_mailbox + 20 == end, "bad_soa", "SOA 长度不一致")
    serial, refresh, retry, expire, minimum = struct.unpack_from("!IIIII", data, after_mailbox)
    return dict(primary=primary, mailbox=mailbox, serial=serial, refresh=refresh, retry=retry,
                expire=expire, minimum=minimum)


def read_record(data, offset, section):
    owner, offset = wire_name(data, offset, root=True)
    require(offset + 10 <= len(data), "missing_record", "DNS 记录头不完整")
    code, dns_class, ttl, size = struct.unpack_from("!HHIH", data, offset)
    start = offset + 10
    end = start + size
    require(end <= len(data), "incomplete_record", "DNS 记录正文不完整")
    variant = TYPES.get(code, f"TYPE{code}")
    if variant == "OPT":
        require(section == "additional" and not owner and ttl >> 16 == 0,
                "unsupported_edns", "仅支持附加区中的标准 EDNS 版本与返回码")
        return Record(owner, variant, ttl, None, section), end
    require(owner and dns_class == 1, "unsupported_record_class", "记录必须有名称，并属于 IN 类")
    body = data[start:end]
    value = None
    if variant in ("A", "AAAA"):
        expected_size = 4 if variant == "A" else 16
        require(size == expected_size, "wrong_address_length", "地址记录长度不符")
        value = str(ipaddress.ip_address(body))
    elif variant == "CNAME":
        value, after = wire_name(data, start, end)
        require(after == end, "bad_alias_length", "CNAME 记录长度不符")
    elif variant == "SOA":
        value = read_soa(data, start, end)
    return Record(owner, variant, ttl, value, section), end


def parse(message, question):
    require(isinstance(message, bytes) and 12 <= len(message) <= 4096,
            "wire_bounds", "报文长度不在接收范围内")
    token, flags, qcount, answer, authority, additional = struct.unpack_from("!HHHHHH", message)
    require(flags & 0x8000 and not flags & 0x7800 and not flags & 0x0040,
            "response_flags", "需要标准 DNS 响应")
    require(qcount == 1 and answer + authority + additional <= 100,
            "section_counts", "问题数量或记录总量无效")
    actual, offset = read_question(message, 12)
    require(actual == question, "question_mismatch", "响应与声明的问题不一致")
    truncated = bool(flags & 0x0200)
    recursive = bool(flags & 0x0080)
    if truncated:
        return Message(token, flags & 0xF, True, recursive, (actual,), ())
    records = []
    for section, count in (("answer", answer), ("authority", authority), ("additional", additional)):
        for _ in range(count):
            entry, offset = read_record(message, offset, section)
            records.append(entry)
    require(offset == len(message), "unexpected_bytes", "报文存在未声明的数据")
    require(sum(item.variant == "OPT" for item in records) <= 1,
            "duplicate_opt", "报文含多个 EDNS 记录")
    return Message(token, flags & 0xF, False, recursive, (actual,), tuple(records))
