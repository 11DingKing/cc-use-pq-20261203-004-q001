import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from examples.lab import (
    BAD_AAAA, DUAL_GROUP, LEGACY_A, LEGACY_COMBO, NEW_A, NEW_AAAA, NEW_COMBO,
    NORTH, OWNER, SOUTH, aaaa_probe, answer, at, dual_policy, group_lookup,
    lookup, policy, probe,
)
from reel_dns.application import Service
from reel_dns.values import Problem, fingerprint


class DualStackFixture(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.path = self.home / "dual.sqlite"
        self.point = "2026-12-04T01:00:00.000Z"
        self.service = Service(self.path, lambda: self.point)
        self.addCleanup(lambda: self.service.database.close())
        self.initial = self.service.initialize(dual_policy(), "coordinator")

    def group(self, seconds=3, day=3, **kwargs):
        return self.service.group_lookup(group_lookup(seconds, day, **kwargs))["items"][0]

    def family(self, kind, seconds=3, site=NORTH):
        return self.service.lookup(lookup(site, seconds, host=OWNER, kind=kind))["items"][0]

    def ingest_pair_cross_combo(self):
        self.service.ingest(probe("d-old-a", at(1), message=answer(LEGACY_A, ttl=300)))
        self.service.ingest(aaaa_probe("d-new-aaaa", NEW_AAAA, captured=at(2), ttl=300))


class GroupDecision(DualStackFixture):
    def test_missing_families_wait_then_cross_combo_is_mismatch(self):
        empty = self.group(2)
        self.assertEqual(empty["state"], "waiting")
        self.assertEqual(empty["waiting_for"], ["A", "AAAA"])
        self.assertEqual(empty["access"], "pending")

        self.service.ingest(probe("d-old-a", at(1), message=answer(LEGACY_A, ttl=300)))
        waiting = self.group(2)
        self.assertEqual(waiting["state"], "waiting")
        self.assertEqual(waiting["reason"], "family_absent")
        self.assertEqual(waiting["waiting_for"], ["AAAA"])
        self.assertEqual(waiting["families"]["A"]["state"], "positive")
        self.assertEqual(waiting["families"]["A"]["observation"], "d-old-a")
        self.assertEqual(waiting["families"]["A"]["source"]["resolver"], "onsite")
        self.assertEqual(waiting["families"]["AAAA"], {"state": "missing"})

        # 旧 A 已在库；helper 中的同编号 A 观察幂等，这里只需补新 AAAA。
        self.service.ingest(aaaa_probe("d-new-aaaa", NEW_AAAA, captured=at(2), ttl=300))
        mismatch = self.group(3)
        self.assertEqual(mismatch["state"], "combination_mismatch")
        self.assertEqual(mismatch["reason"], "no_approved_combo")
        self.assertEqual(mismatch["access"], "refused")
        self.assertIsNone(mismatch["combo"])
        self.assertEqual(mismatch["matches"], {"A": [LEGACY_COMBO], "AAAA": [NEW_COMBO]})
        self.assertEqual(mismatch["families"]["A"]["addresses"], [LEGACY_A])
        self.assertEqual(mismatch["families"]["AAAA"]["addresses"], [NEW_AAAA])
        self.assertEqual(mismatch["families"]["A"]["observation"], "d-old-a")
        self.assertEqual(mismatch["families"]["AAAA"]["observation"], "d-new-aaaa")
        self.assertEqual(mismatch["families"]["AAAA"]["source"]["endpoint"], "192.0.2.2")

        # 晚到的 AAAA 没有覆盖仍在使用的旧 IPv4 单栈依据。
        old_client = self.family("A", 3)
        self.assertEqual(old_client["state"], "usable")
        self.assertEqual(old_client["value"]["addresses"], [LEGACY_A])
        self.assertTrue(self.service.verify()["ok"])

    def test_matching_pair_confirms_with_intersection_interval(self):
        self.service.ingest(probe("d-new-a", at(10), message=answer(NEW_A, ttl=300)))
        self.service.ingest(aaaa_probe("d-short-aaaa", NEW_AAAA, captured=at(2), ttl=60))

        confirmed = self.group(11)
        self.assertEqual(confirmed["state"], "confirmed")
        self.assertEqual(confirmed["reason"], "same_approved_combo")
        self.assertEqual(confirmed["access"], "granted")
        self.assertEqual(confirmed["combo"], NEW_COMBO)
        self.assertEqual(confirmed["interval"], {"from": at(10), "until": at(62)})
        self.assertEqual(confirmed["expires"], at(62))

        self.assertEqual(self.group(61)["state"], "confirmed")
        later = self.group(63)
        self.assertEqual(later["state"], "waiting")
        self.assertEqual(later["waiting_for"], ["AAAA"])
        self.assertEqual(later["reason"], "family_expired")
        self.assertEqual(later["families"]["A"]["state"], "positive")
        self.assertEqual(later["families"]["AAAA"]["state"], "expired")

        # 只剩 A 族有效时，新旧客户端分别查询族级依据。
        self.assertEqual(self.family("A", 63)["state"], "usable")
        aaaa = self.family("AAAA", 63)
        self.assertEqual(aaaa["state"], "expired")
        self.assertNotIn("value", aaaa)
        self.assertTrue(self.service.verify()["ok"])

    def test_non_compliant_ipv6_is_evidence_invalid_not_waiting(self):
        self.service.ingest(probe("d-old-a", at(1), message=answer(LEGACY_A, ttl=300)))
        bad = self.service.ingest(aaaa_probe("d-bad-aaaa", BAD_AAAA, captured=at(2), ttl=30))
        self.assertEqual(bad["verdict"]["status"], "denied")
        self.assertEqual(bad["verdict"]["reason"], "address_outside_policy")
        self.assertEqual(bad["action"], "withdrawn")
        self.assertEqual(self.family("AAAA", 3)["state"], "withdrawn")

        verdict = self.group(3)
        self.assertEqual(verdict["state"], "evidence_invalid")
        self.assertEqual(verdict["invalid_families"], ["AAAA"])
        self.assertEqual(verdict["access"], "refused")
        self.assertEqual(verdict["families"]["AAAA"]["state"], "rejected")
        self.assertEqual(verdict["families"]["AAAA"]["reason"], "address_outside_policy")
        self.assertEqual(verdict["families"]["AAAA"]["observation"], "d-bad-aaaa")
        self.assertEqual(verdict["families"]["A"]["state"], "positive")
        self.assertTrue(self.service.verify()["ok"])

    def test_conflict_is_also_invalid_evidence(self):
        self.service.ingest(probe("c-a1", at(1), message=answer("192.0.2.45", ttl=300)))
        self.service.ingest(probe("c-a2", at(1), message=answer("192.0.2.46", ttl=300)))
        self.service.ingest(aaaa_probe("c-aaaa", NEW_AAAA, captured=at(2), ttl=300))
        verdict = self.group(3)
        self.assertEqual(verdict["state"], "evidence_invalid")
        self.assertEqual(verdict["invalid_families"], ["A"])
        self.assertEqual(verdict["families"]["A"]["state"], "conflict")

    def test_analysis_log_carries_group_snapshot(self):
        self.ingest_pair_cross_combo()
        events = self.service.logs(limit=100)["events"]
        noted = {event["entry"].get("id"): event["entry"].get("group") for event in events}
        self.assertEqual(noted["d-old-a"]["state"], "waiting")
        self.assertEqual(noted["d-new-aaaa"]["state"], "combination_mismatch")
        self.assertTrue(self.service.verify()["ok"])

    def test_query_by_name_resolves_registered_group(self):
        self.ingest_pair_cross_combo()
        by_name = self.group(3, by_name=True)
        self.assertEqual(by_name["group"], DUAL_GROUP)
        self.assertEqual(by_name["name"], OWNER)
        self.assertEqual(by_name["state"], "combination_mismatch")

    def test_query_rejects_bad_documents(self):
        with self.assertRaises(Problem) as empty:
            self.service.group_lookup({"site": NORTH, "reference": at(3), "items": []})
        self.assertEqual(empty.exception.code, "scope_limit")
        with self.assertRaises(Problem) as unknown:
            self.service.group_lookup({"site": NORTH, "reference": at(3),
                                       "items": [{"group": DUAL_GROUP, "bogus": 1}]})
        self.assertEqual(unknown.exception.code, "unknown_fields")
        with self.assertRaises(Problem) as selector:
            self.service.group_lookup({"site": NORTH, "reference": at(3), "items": [{}]})
        self.assertEqual(selector.exception.code, "group_selector_required")


class SiteAndComboScoping(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        doc = dual_policy()
        south = doc["sites"][1]
        south["rules"][0]["addresses"].append("2001:db8:100::/48")
        south["groups"] = [{
            "id": "south-dual", "name": OWNER,
            "combos": [{"id": "south-line",
                        "a_addresses": ["198.51.100.0/24"],
                        "aaaa_addresses": ["2001:db8:100::/48"]}],
        }]
        self.service = Service(self.home / "cross.sqlite", lambda: "2026-12-04T01:00:00.000Z")
        self.addCleanup(lambda: self.service.database.close())
        self.service.initialize(doc, "coordinator")

    def test_same_name_across_sites_and_combos_is_not_spliced(self):
        self.service.ingest(probe("n-a", at(1), message=answer(LEGACY_A, ttl=300)))
        self.service.ingest(aaaa_probe("n-aaaa", NEW_AAAA, captured=at(2), ttl=300))
        self.service.ingest(probe("s-a", at(1), message=answer("198.51.100.12", ttl=300), site=SOUTH))
        self.service.ingest(aaaa_probe("s-aaaa", "2001:db8:100::12", captured=at(2),
                                        ttl=300, site=SOUTH))

        north = self.service.group_lookup({"site": NORTH, "reference": at(3),
                                           "items": [{"group": DUAL_GROUP}]})["items"][0]
        south = self.service.group_lookup({"site": SOUTH, "reference": at(3),
                                           "items": [{"group": "south-dual"}]})["items"][0]
        self.assertEqual(north["state"], "combination_mismatch")
        self.assertEqual(north["matches"], {"A": [LEGACY_COMBO], "AAAA": [NEW_COMBO]})
        self.assertEqual({north["families"]["A"]["observation"],
                         north["families"]["AAAA"]["observation"]}, {"n-a", "n-aaaa"})
        self.assertEqual(south["state"], "confirmed")
        self.assertEqual(south["combo"], "south-line")
        self.assertEqual({south["families"]["A"]["observation"],
                          south["families"]["AAAA"]["observation"]}, {"s-a", "s-aaaa"})
        self.assertTrue(self.service.verify()["ok"])

    def test_policy_without_groups_reports_unregistered(self):
        plain = Service(self.home / "plain.sqlite", lambda: "2026-12-04T01:00:00.000Z")
        self.addCleanup(lambda: plain.database.close())
        plain.initialize(policy(), "coordinator")
        by_group = plain.group_lookup(group_lookup(3))["items"][0]
        by_name = plain.group_lookup(group_lookup(3, by_name=True))["items"][0]
        self.assertEqual(by_group["state"], "unregistered")
        self.assertEqual(by_group["reason"], "group_not_registered")
        self.assertEqual(by_name["state"], "unregistered")


class ReviewIntegration(DualStackFixture):
    def _candidate(self, combos=None, identifier="dual-next", since=None):
        candidate = dual_policy(id=identifier, since=since or at(0, day=4))
        if combos is not None:
            candidate["sites"][0]["groups"][0]["combos"] = combos
        return candidate

    def test_review_report_recomputes_groups_and_approval_keeps_chain(self):
        self.ingest_pair_cross_combo()
        candidate = self._candidate()
        draft = self.service.propose(
            {"id": "g-review", "expected": self.initial["digest"], "policy": candidate}, "manager")
        entry = next(item for item in draft["report"]["groups"]
                     if item["site"] == NORTH and item["group"] == DUAL_GROUP)
        self.assertEqual(entry["state"], "combination_mismatch")
        self.assertEqual(entry["matches"], {"A": [LEGACY_COMBO], "AAAA": [NEW_COMBO]})
        self.assertEqual(draft["report"]["candidate"], "dual-next")

        proof = {"digest": draft["digest"], "report": fingerprint(draft["report"])}
        approved = self.service.approve("g-review", proof, "reviewer")
        self.assertEqual(approved["state"], "approved")
        self.assertTrue(self.service.verify()["ok"])

    def test_candidate_group_registration_changes_group_review_verdict(self):
        self.ingest_pair_cross_combo()
        merged = [{"id": "merged-line",
                   "a_addresses": ["192.0.2.0/24"],
                   "aaaa_addresses": ["2001:db8::/32"]}]
        draft = self.service.propose(
            {"id": "g-merge", "expected": self.initial["digest"],
             "policy": self._candidate(combos=merged, identifier="dual-merge")}, "manager")
        entry = next(item for item in draft["report"]["groups"]
                     if item["group"] == DUAL_GROUP)
        self.assertEqual(entry["state"], "confirmed")
        self.assertEqual(entry["combo"], "merged-line")
        self.assertEqual(entry["interval"], {"from": at(2), "until": at(301)})
        proof = {"digest": draft["digest"], "report": fingerprint(draft["report"])}
        self.assertEqual(self.service.approve("g-merge", proof, "reviewer")["state"], "approved")
        self.assertTrue(self.service.verify()["ok"])


class CLIGroupCommand(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.home = Path(work.name)
        self.db = self.home / "data" / "dual.sqlite"

    def document(self, identifier, raw):
        path = self.home / (identifier + ".json")
        path.write_text(json.dumps(raw), encoding="utf-8")
        return str(path)

    def call(self, *args, expected=0):
        p = subprocess.run([sys.executable, "-B", "-m", "reel_dns", "--db", str(self.db), *args],
                           capture_output=True, text=True, encoding="utf-8", timeout=8)
        self.assertEqual(p.returncode, expected, (p.stdout, p.stderr))
        return json.loads(p.stdout if expected == 0 else p.stderr)

    def test_group_lookup_and_aliases_over_cli(self):
        self.call("initialize", self.document("policy", dual_policy()), "coordinator")
        self.call("ingest", self.document("old-a",
                  probe("cli-old-a", at(1), message=answer(LEGACY_A, ttl=300))))
        self.call("ingest", self.document("new-aaaa",
                  aaaa_probe("cli-new-aaaa", NEW_AAAA, captured=at(2), ttl=300)))
        doc = self.document("group-doc", group_lookup(3))
        primary = self.call("group-lookup", doc)
        self.assertEqual(primary["items"][0]["state"], "combination_mismatch")
        for alias in ("dual-lookup", "dual-stack", "dual-stack-lookup", "pair-lookup", "group-check"):
            aliased = self.call(alias, self.document("group-" + alias.replace("-", "_"),
                                                      group_lookup(3)))
            self.assertEqual(aliased["items"][0]["state"], "combination_mismatch", alias)
        self.assertTrue(self.call("verify")["ok"])


class DemoScript(unittest.TestCase):
    def test_dual_stack_example_runs_end_to_end(self):
        import contextlib
        import io
        from examples.dual_stack import execute
        with contextlib.redirect_stdout(io.StringIO()):
            summary = execute()
        self.assertTrue(summary["verify_ok"])
        states = [step["state"] for step in summary["trail"]]
        self.assertEqual(states, ["waiting", "combination_mismatch", "confirmed",
                                  "evidence_invalid", "confirmed", "waiting"])


if __name__ == "__main__":
    unittest.main()
