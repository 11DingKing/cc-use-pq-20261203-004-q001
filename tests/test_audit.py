import sqlite3
import unittest

from examples.lab import NORTH, NOW, OWNER, SOUTH, aliases, answer, at, lookup, policy, probe, query
from reel_dns.policy.inspection import permission_diff
from reel_dns.values import Problem
from test_workflow import ReviewFixture


class AuditEvidence(ReviewFixture):
    def test_exports_preserve_scope_and_decision_versions(self):
        self.service.ingest(probe("one", at(1), aliases(ttl=5)))
        self.service.ingest(probe("two", at(2), answer(ttl=9)))
        self.service.ingest(probe("field", at(3), answer("198.51.100.3"), site=SOUTH))
        first = self.service.history(query(limit=1))
        self.assertEqual(first["items"][0]["observation"]["id"], "one")
        second = self.service.history(query(after=first["next"], limit=1, site=NORTH))
        self.assertEqual(second["items"][0]["observation"]["id"], "two")
        self.assertIsNone(second["next"])
        self.assertEqual(self.service.history(query(site=SOUTH))["items"][0]["verdict"]["addresses"],
                         ["198.51.100.3"])
        counts = self.service.trends(query())
        self.assertEqual(counts["matched"], 3)
        self.assertEqual({entry["site"]: entry["outcomes"]["answer"] for entry in counts["groups"]},
                         {NORTH: 2, SOUTH: 1})
        target = self.proposal(aliases=[], ttl_ceiling=20)["policy"]
        target["sites"][0]["rules"][0]["ttl_ceiling"] = 5
        target["sites"][0]["rules"][0]["negative_ceiling"] = 5
        Replay = self.service.replay({"candidate": target, "scope": query(site=NORTH)})
        self.assertEqual(Replay["summary"], {"disposition": 1, "lifetime": 1})
        self.assertEqual(self.service.capture_report("one")["verdict"]["status"], "answer")
        diff = permission_diff({"selectors": [{"site": NORTH, "name": OWNER}, {"site": SOUTH, "name": OWNER}],
                                "before": policy(), "after": target})
        self.assertEqual([row["transition"] for row in diff["results"]], ["permissions_changed", "identical"])
        self.assertEqual(diff["results"][0]["fields"], ["names", "negative_ttl", "ttl"])

    def test_cross_site_matrix_retains_missing_and_positive_split(self):
        self.service.ingest(probe("north", at(1), answer()))
        self.service.ingest(probe("south", at(1), answer("198.51.100.12"), site=SOUTH))
        combined = self.service.matrix({"sites": [NORTH, SOUTH, "unknown-site"], "reference": at(2),
                                        "questions": [{"name": OWNER, "type": "A"}]})
        item = combined["results"][0]
        self.assertTrue(item["divergent_positive"])
        self.assertEqual(item["status_counts"], {"positive": 2, "unknown_site": 1})
        self.assertEqual(item["sites"][1]["addresses"], ["198.51.100.12"])
        ref = self.service.matrix({"sites": [NORTH, SOUTH], "reference": at(2),
                                   "questions": [{"name": OWNER, "type": "AAAA"}]})
        self.assertFalse(ref["results"][0]["divergent_positive"])
        self.assertEqual(ref["results"][0]["status_counts"], {"missing": 2})

    def test_log_anchor_and_actual_packet_binding(self):
        self.service.ingest(probe("signed-a", at(1), aliases()))
        self.service.ingest(probe("signed-b", at(2), answer()))
        summary = self.service.packet_summary("signed-a")
        self.assertEqual(summary["wire"]["records"], [{"section": "answer", "type": "A", "count": 1},
                                                     {"section": "answer", "type": "CNAME", "count": 1}])
        self.assertTrue(summary["wire"]["transaction_match"])
        first = self.service.logs(limit=2)
        second = self.service.logs(**first["next"])
        self.assertEqual(second["events"][0]["entry"]["id"], "signed-b")
        with self.assertRaises(Problem) as invalid:
            self.service.logs(after=2, anchor="f" * 64)
        self.assertEqual(invalid.exception.code, "wrong_anchor")
        corrupt = sqlite3.connect(self.path)
        try:
            corrupt.execute("UPDATE observations SET wire=? WHERE id='signed-a'", (answer("192.0.2.56"),))
            corrupt.commit()
            self.assertEqual(self.service.packet_summary("signed-a")["integrity"], "wire_integrity")
            errors = self.service.verify()
            self.assertFalse(errors["ok"])
            self.assertTrue(any(row["cause"] == "observation_unreadable" for row in errors["issues"]))
        finally:
            corrupt.close()

    def test_removing_cache_row_is_detected_from_replayed_history(self):
        self.service.ingest(probe("persisted", at(1), answer()))
        self.assertEqual(self.service.lookup(lookup(seconds=3))["items"][0]["state"], "usable")
        direct = sqlite3.connect(self.path)
        try:
            direct.execute("DELETE FROM advice")
            direct.commit()
            self.assertEqual(self.service.lookup(lookup(seconds=3))["items"][0]["state"], "missing")
            checked = self.service.verify()
            self.assertEqual(checked["issues"], [{"scope": [NORTH, OWNER, "A", "winter"], "cause": "advice_missing"}])
        finally:
            direct.close()


class IncidentEvidence(ReviewFixture):
    def test_open_security_incident_then_close_with_current_safe_observation(self):
        start = self.service.ingest(probe("outside", at(2), answer("203.0.113.21")))
        self.assertEqual(start["action"], "withdrawn")
        incident = self.service.incident_open({"id": "incident", "observation": "outside",
                                              "assigned": "triage", "reason": "解析记录不符合站点范围"}, "lead")
        self.assertEqual(incident["status"], "open")
        with self.assertRaises(Problem) as bad:
            self.service.incident_resolve("incident", {"decision": "closed", "reason": "重复", "snapshot": incident["snapshot"]}, "lead")
        self.assertEqual(bad.exception.code, "not_assigned")
        with self.assertRaises(Problem) as absent:
            self.service.incident_resolve("incident", {"decision": "cleared", "reason": "判断恢复",
                                                      "snapshot": incident["snapshot"]}, "triage")
        self.assertEqual(absent.exception.code, "recovery_required")
        self.point = at(7, 4)
        self.service.ingest(probe("fixed", at(6, 4), answer(ttl=10)))
        disposition = {"decision": "cleared", "reason": "恢复记录通过核对",
                       "snapshot": incident["snapshot"], "recovery": "fixed"}
        result = self.service.incident_resolve("incident", disposition, "triage")
        self.assertEqual(result["status"], "cleared")
        self.assertEqual(result["record"]["resolution"]["recovery"], "fixed")
        self.assertEqual(self.service.incident_resolve("incident", disposition, "triage"), result)
        self.assertEqual(self.service.incident_list({"status": "open"})["items"], [])
        self.reopen()
        self.assertEqual(self.service.incident_list({"status": "cleared"})["items"], [result])
        self.assertEqual(self.service.verify()["issues"], [])

    def test_no_response_is_not_a_security_incident(self):
        timeout = probe("interrupted", at(2), event="timeout")
        self.assertEqual(self.service.ingest(timeout)["verdict"]["status"], "unavailable")
        with self.assertRaises(Problem) as bad:
            self.service.incident_open({"id": "noise", "observation": "interrupted",
                                        "assigned": "triage", "reason": "观察无答复"}, "lead")
        self.assertEqual(bad.exception.code, "not_security_signal")
        self.assertEqual(self.service.incident_list({})["items"], [])


if __name__ == "__main__":
    unittest.main()
