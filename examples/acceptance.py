"""通过公开命令检查合成报文入库、到期和审批。"""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys

from examples.lab import NORTH, aliases, at, lookup, policy, probe
from reel_dns.values import fingerprint


def execute():
    with TemporaryDirectory() as work:
        root = Path(work)
        db = root / "evidence.sqlite"

        def call(*args):
            result = subprocess.run([sys.executable, "-B", "-m", "reel_dns", "--db", str(db), *args],
                                    capture_output=True, check=True, text=True, timeout=8)
            return json.loads(result.stdout)

        def document(title, value):
            path = root / (title + ".json")
            path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
            return str(path)

        active = call("initialize", document("initial", policy()), "operator")
        outcome = call("ingest", document("one", probe("observed", at(1), aliases(ttl=6))))
        assert outcome["verdict"]["status"] == "answer"
        old = call("lookup", document("lookup-before", lookup(NORTH, 3)))
        later = call("lookup", document("lookup-after", lookup(NORTH, 7)))
        assert old["items"][0]["state"] == "usable"
        assert later["items"][0]["state"] == "expired"
        next_policy = policy("verified-next", at(0, day=4))
        next_policy["sites"][0]["rules"][0]["aliases"] = []
        proposal = call("propose", document("change", {"id": "change", "expected": active["digest"],
                                                         "policy": next_policy}), "operator")
        assert proposal["report"]["affected"][0]["reason"] == "alias_outside_policy"
        proof = document("reference", {"digest": proposal["digest"], "report": fingerprint(proposal["report"])})
        approval = call("approve", "change", proof, "reviewer")
        assert approval["state"] == "approved"
        switched = call("lookup", document("lookup-switched", lookup(NORTH, 3, day=4)))
        assert switched["items"][0]["state"] == "missing"
        verified = call("verify")
        assert verified["ok"] and verified["through"] == 5
        print(json.dumps({"DNS": outcome["verdict"]["status"], "elapsed": later["items"][0]["state"],
                          "candidate": proposal["report"]["affected"][0]["reason"],
                          "new_view": switched["items"][0]["state"], "verified_events": verified["through"]}))


if __name__ == "__main__":
    execute()
