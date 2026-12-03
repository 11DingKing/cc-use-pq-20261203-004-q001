import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from examples.lab import NORTH, at, policy, probe, query
from reel_dns.values import fingerprint


class CLI(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.home = Path(work.name)
        self.db = self.home / "data" / "site.sqlite"

    def document(self, identifier, raw):
        file = self.home / (identifier + ".json")
        file.write_text(json.dumps(raw), encoding="utf-8")
        return str(file)

    def call(self, *args, expected=0):
        p = subprocess.run([sys.executable, "-B", "-m", "reel_dns", "--db", str(self.db), *args],
                           capture_output=True, text=True, encoding="utf-8", timeout=5)
        self.assertEqual(p.returncode, expected, (p.stdout, p.stderr))
        if expected == 1:
            return json.loads(p.stderr)
        return json.loads(p.stdout)

    def test_distinct_commands_keep_the_same_state(self):
        self.assertEqual(self.call("verify", expected=1)["error"], "database_missing")
        setup = self.call("initialize", self.document("policy", policy()), "coordinator")
        self.assertTrue(self.db.is_file())
        observation = self.call("ingest", self.document("reply", probe("cli-reply")))
        self.assertEqual(observation["action"], "stored")
        summary = self.call("packet-summary", "cli-reply")
        self.assertTrue(summary["wire"]["transaction_match"])
        self.assertEqual(self.call("capture-report", "cli-reply")["verdict"]["addresses"], ["192.0.2.41"])
        out = self.call("history", self.document("query", query(limit=1, site=NORTH)))
        self.assertEqual(len(out["items"]), 1)
        self.assertEqual(out["items"][0]["observation"]["id"], "cli-reply")
        view = self.call("lookup", self.document("lookup", {"site": NORTH,
                        "reference": at(1), "items": [{"name": "tickets.events.test", "type": "A"}]}))
        self.assertEqual(view["items"][0]["state"], "usable")
        draft = self.call("propose", self.document("proposal", {"id": "change",
            "expected": setup["digest"], "policy": policy("next", at(0, day=4))}), "coordinator")
        self.assertEqual(draft["state"], "proposed")
        proof = self.document("proof", {"digest": draft["digest"], "report": fingerprint(draft["report"])})
        self.assertEqual(self.call("approve", "change", proof, "reviewer")["state"], "approved")
        self.assertEqual(self.call("show-policy", at(0, day=3))["policy"], "winter")
        self.assertEqual(self.call("show-policy", at(0, day=4))["policy"], "next")
        self.assertTrue(self.call("verify")["ok"])

    def test_oversized_input_has_no_database_side_effect(self):
        target = self.home / "input.json"
        target.write_bytes(b" " * 1_048_577)
        result = self.call("initialize", str(target), "operator", expected=1)
        self.assertEqual(result["error"], "file_large")
        self.assertFalse(self.db.exists())


if __name__ == "__main__":
    unittest.main()
