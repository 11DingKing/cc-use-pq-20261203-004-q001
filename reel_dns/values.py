from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re


class Problem(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def require(condition, code, message):
    if not condition:
        raise Problem(code, message)


def shape(raw, required, optional=()):
    require(isinstance(raw, dict), "object_required", "需要 JSON 对象")
    missing = set(required) - raw.keys()
    unknown = raw.keys() - set(required) - set(optional)
    require(not missing, "missing_fields", f"字段缺失：{', '.join(sorted(missing))}")
    require(not unknown, "unknown_fields", f"未知字段：{', '.join(sorted(unknown))}")
    return raw


def sequence(raw, low, high):
    require(isinstance(raw, list) and low <= len(raw) <= high, "wrong_list_size", "条目数量无效")
    return raw


def integer(raw, low, high):
    require(type(raw) is int and low <= raw <= high, "invalid_integer", "整数超出范围")
    return raw


def one_of(raw, supported):
    require(raw in supported, "invalid_option", "选项不在允许范围")
    return raw


def name(raw):
    require(isinstance(raw, str) and raw.isascii() and 0 < len(raw) <= 254,
            "invalid_dns_name", "需要 ASCII DNS 名称")
    value = raw.lower().removesuffix(".")
    labels = value.split(".")
    require(len(value) <= 253 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                    for label in labels), "invalid_dns_name", "DNS 标签无效")
    return value


def handle(raw):
    require(isinstance(raw, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,47}", raw),
            "invalid_id", "需要小写编号")
    return raw


def note(raw):
    require(isinstance(raw, str) and 0 < len(raw.strip()) <= 250
            and not any(ord(ch) < 32 for ch in raw), "invalid_note", "说明无效")
    return raw.strip()


def timestamp(raw):
    require(isinstance(raw, str) and re.fullmatch(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", raw),
            "invalid_time", "需要包含三位小数的 UTC 时间")
    try:
        parsed = datetime.fromisoformat(raw.removesuffix("Z")).replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise Problem("invalid_time", "时间无效") from error
    elapsed = parsed - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (elapsed.days * 86400 + elapsed.seconds) * 1000 + elapsed.microseconds // 1000


def to_wire_time(millis):
    return datetime.fromtimestamp(millis / 1000, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def time_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def unique(items, key=lambda value: value):
    output = {}
    for item in items:
        keyvalue = key(item)
        require(keyvalue not in output, "duplicate_value", f"重复条目：{keyvalue}")
        output[keyvalue] = item
    return output


def address(raw):
    require(isinstance(raw, str) and "%" not in raw, "invalid_address", "需要规范地址")
    try:
        return ipaddress.ip_address(raw)
    except ValueError as error:
        raise Problem("invalid_address", "IP 地址无效") from error


def network(raw):
    require(isinstance(raw, str) and "/" in raw and "%" not in raw, "invalid_prefix", "需要规范网段")
    try:
        return ipaddress.ip_network(raw, strict=True)
    except ValueError as error:
        raise Problem("invalid_prefix", "网段无效") from error


def matches_suffix(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def fingerprint(value):
    return hashlib.sha256(encode(value).encode("utf-8")).hexdigest()


def hash_id(raw):
    require(isinstance(raw, str) and re.fullmatch(r"[0-9a-f]{64}", raw),
            "invalid_fingerprint", "需要 SHA-256 指纹")
    return raw


def decode(raw):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate_field", f"重复 JSON 字段 {key}")
            result[key] = value
        return result

    def bad_constant(raw):
        raise Problem("nonfinite_json", f"JSON 常量无效 {raw}")

    try:
        return json.loads(raw, object_pairs_hook=object_pairs, parse_constant=bad_constant)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise Problem("invalid_json", "无法读取 JSON") from error
