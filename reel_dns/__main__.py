from pathlib import Path
import argparse
import sqlite3
import sys

from reel_dns.application import Service
from reel_dns.policy.inspection import permission_diff
from reel_dns.values import Problem, decode, encode, require


COMMANDS = {
    "initialize": ("document", "operator"),
    "propose": ("document", "operator"),
    "approve": ("review", "document", "operator"),
    "withdraw": ("review", "document", "operator"),
    "ingest": ("document",),
    "capture-report": ("identifier",),
    "packet-summary": ("identifier",),
    "review-report": ("identifier",),
    "show-policy": ("at",),
    "lookup": ("document",),
    "group-lookup": ("document",),
    "history": ("document",),
    "trends": ("document",),
    "replay": ("document",),
    "timeline": ("document",),
    "policy-diff": ("document",),
    "matrix": ("document",),
    "incident-open": ("document", "operator"),
    "incident-resolve": ("incident", "document", "operator"),
    "incident-list": ("document",),
    "logs": ("after", "limit", "anchor"),
    "verify": (),
}

# 成组确认命令的同义入口，最终都落到 Service.group_lookup。
COMMAND_ALIASES = {
    "dual-lookup": "group-lookup",
    "dual-stack": "group-lookup",
    "dual-stack-lookup": "group-lookup",
    "dual-check": "group-lookup",
    "pair-lookup": "group-lookup",
    "combo-lookup": "group-lookup",
    "group-check": "group-lookup",
    "group-confirm": "group-lookup",
    "group-verify": "group-lookup",
    "stack-lookup": "group-lookup",
}


def read_json(raw):
    path = Path(raw)
    require(path.is_file(), "file_required", "需要本地输入文件")
    with path.open("rb") as file:
        content = file.read(1_048_577)
    require(len(content) <= 1_048_576, "file_large", "输入文件超过 1 MiB")
    return decode(content.decode("utf-8"))


def build():
    cli = argparse.ArgumentParser(prog="reel_dns", description="放映点 DNS 通信审查")
    cli.add_argument("--db", type=Path, default=Path("state/dns.sqlite"))
    subparsers = cli.add_subparsers(dest="action", required=True)
    for action, values in COMMANDS.items():
        aliases = tuple(alias for alias, canonical in COMMAND_ALIASES.items()
                        if canonical == action)
        sub = subparsers.add_parser(action, aliases=aliases) if aliases else subparsers.add_parser(action)
        for arg in values:
            if arg in ("after", "limit"):
                sub.add_argument(arg, type=int, nargs="?", default=0 if arg == "after" else 25)
            elif arg in ("at", "anchor"):
                sub.add_argument(arg, nargs="?")
            else:
                sub.add_argument(arg)
    return cli


def run(arguments=None):
    args = vars(build().parse_args(arguments))
    file = args.pop("db")
    requested = args.pop("action")
    action = COMMAND_ALIASES.get(requested, requested)
    if "document" in args:
        args["document"] = read_json(args["document"])
    if action == "policy-diff":
        return permission_diff(args["document"])
    if action == "initialize":
        file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    else:
        require(file.is_file(), "database_missing", "找不到记录库")
    with Service(file) as service:
        method = getattr(service, action.replace("-", "_"))
        result = method(*args.values())
    return result


def main():
    try:
        result = run()
        print(encode(result))
        if result.get("issues") or result.get("ok") is False:
            return 2
        return 0
    except (Problem, UnicodeError, OSError, sqlite3.Error) as error:
        print(encode({"error": getattr(error, "code", "runtime_error"), "message": str(error)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
