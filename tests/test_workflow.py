from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import sqlite3
import unittest

from examples.lab import EDGE, NOW, NORTH, OWNER, SOUTH, aliases, answer, at, authority, lookup, packet, policy, probe, query
from reel_dns.application import Service
from reel_dns.values import Problem, fingerprint


class ReviewFixture(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "policy.sqlite"
        self.point = NOW
        self.service = Service(self.path, lambda: self.point)
        self.addCleanup(lambda: self.service.database.close())
        self.original = self.service.initialize(policy(), "leader")

    def reopen(self):
        self.service.database.close()
        self.service = Service(self.path, lambda: self.point)

    def proposal(self, name="change", **overrides):
        planned = policy(id="renewal", since=at(0, 4))
        planned["sites"][0]["rules"][0].update(overrides)
        return {"id": name, "expected": self.original["digest"], "policy": planned}

    @staticmethod
    def reference(report):
        return {"digest": report["digest"], "report": fingerprint(report["report"])}

    def value(self, t=1, kind="A", site=NORTH, day=3):
        return self.service.lookup(lookup(site, t, kind=kind, day=day))["items"][0]


class Cache(ReviewFixture):
    def test_capture_idempotence_and_restart(self):
        received = probe("once")
        first = self.service.ingest(received)
        self.assertEqual(first["action"], "stored")
        self.assertFalse(first["repeated"])
        self.assertEqual(first["policy"], "winter")
        self.assertEqual(first["verdict"]["addresses"], ["192.0.2.41"])
        self.assertEqual(first["observation"]["question"], {"name": OWNER, "type": "A"})
        self.assertNotIn("message", first["observation"])
        self.reopen()
        returned = self.service.ingest({**received, "question": {"name": OWNER.upper() + ".", "type": "A"}})
        self.assertEqual(returned, {**first, "repeated": True})
        with self.assertRaises(Problem) as bad:
            self.service.ingest({**received, "token": 42})
        self.assertEqual(bad.exception.code, "capture_conflict")
        self.assertEqual(self.service.logs()["checkpoint"]["after"], 2)
        self.assertEqual(self.value()["observation"], "once")
        self.assertTrue(self.service.verify()["ok"])

    def test_late_and_unauthorized_records_do_not_refresh_caches(self):
        self.service.ingest(probe("fresh", at(3), answer(ttl=10)))
        late = self.service.ingest(probe("late", at(1), aliases(ttl=25)))
        self.assertEqual(late["action"], "historical_only")
        bad = self.service.ingest(probe("wrong-peer", at(5), endpoint="203.0.113.23"))
        self.assertEqual(bad["action"], "audit_only")
        self.assertEqual(bad["verdict"]["reason"], "resolver_address_mismatch")
        timeout = self.service.ingest(probe("lost", at(7), event="timeout"))
        self.assertEqual(timeout["verdict"]["reason"], "observation_timeout")
        self.assertEqual(timeout["action"], "audit_only")
        self.assertEqual(self.value(12)["state"], "usable")
        expired = self.value(13)
        self.assertEqual(expired["state"], "expired")
        self.assertNotIn("value", expired)
        self.assertEqual(expired["expires"], at(13))
        self.assertEqual(self.value(2)["state"], "unavailable_at_time")
        self.assertEqual(self.service.verify()["issues"], [])

    def test_same_capture_time_conflict_stays_closed_until_new_verified_input(self):
        self.service.ingest(probe("a", at(1), answer("192.0.2.45", ttl=30)))
        shortened = self.service.ingest(probe("b", at(1), answer("192.0.2.45", ttl=5)))
        self.assertEqual(shortened["action"], "shorter_lifetime")
        self.assertEqual(self.value(3)["expires"], at(6))
        conflict = self.service.ingest(probe("c", at(1), answer("192.0.2.46", ttl=5)))
        self.assertEqual(conflict["action"], "same_time_conflict")
        self.assertEqual(self.value(3)["state"], "conflict")
        self.service.ingest(probe("d", at(1), answer("192.0.2.46", ttl=5)))
        self.assertEqual(self.value(3)["state"], "conflict")
        self.service.ingest(probe("e", at(4), answer("192.0.2.48", ttl=5)))
        self.assertEqual(self.value(6)["value"]["addresses"], ["192.0.2.48"])
        self.assertEqual(self.value(9)["state"], "expired")
        self.assertTrue(self.service.verify()["ok"])

    def test_negative_scope_uses_query_type_and_site(self):
        self.service.ingest(probe("negative", at(1), packet(flags=0x8183, authorities=(authority(minimum=8),))))
        self.service.ingest(probe("dual", at(2), answer("2001:db8::27", kind="AAAA"),
                                  question={"name": OWNER, "type": "AAAA"}))
        self.assertEqual(self.value(2)["value"]["status"], "nxdomain")
        self.assertEqual(self.value(2, "AAAA")["value"]["status"], "answer")
        self.assertEqual(self.value(2, "A", SOUTH)["state"], "missing")
        self.assertEqual(self.value(9)["state"], "expired")
        self.assertEqual(self.value(9, "AAAA")["state"], "usable")

    def test_validation_failure_rolls_back_receipt_and_projection(self):
        connection = sqlite3.connect(self.path)
        try:
            connection.executescript("""CREATE TRIGGER pause BEFORE INSERT ON logs
                                     BEGIN SELECT RAISE(ABORT,'journal unavailable'); END;""")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "journal unavailable"):
                self.service.ingest(probe("will-retry"))
            self.assertEqual(self.value()["state"], "missing")
            self.assertEqual(self.service.history(query())["items"], [])
            self.assertEqual(len(self.service.logs()["events"]), 1)
            connection.executescript("DROP TRIGGER pause;")
            again = self.service.ingest(probe("will-retry"))
            self.assertFalse(again["repeated"])
            self.assertEqual(again["action"], "stored")
            self.assertTrue(self.service.verify()["ok"])
        finally:
            connection.close()


class Revision(ReviewFixture):
    def test_proposal_replay_and_policy_binding(self):
        self.service.ingest(probe("old-content", at(2), aliases()))
        command = self.proposal(aliases=[])
        draft = self.service.propose(command, "manager")
        self.assertEqual(draft["state"], "proposed")
        self.assertEqual(draft["report"]["checked"], 1)
        affected = draft["report"]["affected"]
        self.assertEqual(affected[0]["recorded"], "answer")
        self.assertEqual(affected[0]["proposed"], "denied")
        self.assertEqual(affected[0]["reason"], "alias_outside_policy")
        self.assertEqual(draft, self.service.propose(command, "manager"))
        with self.assertRaises(Problem) as invalid:
            self.service.approve("change", {**self.reference(draft), "report": "0" * 64}, "auditor")
        self.assertEqual(invalid.exception.code, "review_evidence_mismatch")
        accepted = self.service.approve("change", self.reference(draft), "auditor")
        self.assertEqual(accepted["state"], "approved")
        self.assertEqual(accepted, self.service.approve("change", self.reference(draft), "auditor"))
        self.reopen()
        self.assertTrue(self.service.verify()["ok"])
        self.assertEqual(self.service.show_policy(at(3))["policy"], "winter")
        self.assertEqual(self.service.show_policy(at(3, 4))["policy"], "renewal")
        self.assertEqual(self.value(3, day=4)["state"], "missing")
        self.assertEqual(self.value(3)["value"]["aliases"], [EDGE])
        late = self.service.ingest(probe("late-capture", at(3), aliases(ttl=16)))
        self.assertEqual(late["policy"], "winter")
        self.assertEqual(self.value(1, day=4)["state"], "missing")

    def test_capture_between_review_and_approval_requires_new_basis(self):
        original = self.service.ingest(probe("before-proposal", at(2)))
        self.assertEqual(original["action"], "stored")
        candidate = self.proposal(addresses=["192.0.2.41/32"])
        draft = self.service.propose(candidate, "manager")
        self.service.ingest(probe("after-proposal", at(3), answer("192.0.2.51")))
        with self.assertRaises(Problem) as mismatch:
            self.service.approve("change", self.reference(draft), "auditor")
        self.assertEqual(mismatch.exception.code, "review_data_changed")
        self.assertEqual(self.service.show_policy()["policy"], "winter")
        closed = self.service.withdraw("change", self.reference(draft), "auditor")
        self.assertEqual(closed["state"], "withdrawn")
        redo = self.service.propose({**candidate, "id": "updated-proposal"}, "manager")
        self.assertEqual(redo["report"]["affected"][0]["observation"], "after-proposal")
        self.assertEqual(self.service.approve("updated-proposal", self.reference(redo), "auditor")["state"], "approved")
        self.assertEqual(self.service.verify()["issues"], [])

    def test_timeline_partitions_expiry_and_policy_activation(self):
        self.service.ingest(probe("first", at(1), answer(ttl=3)))
        self.service.ingest(probe("second", at(8), answer(ttl=4)))
        planned = self.proposal()
        planned["policy"]["since"] = at(15)
        pending = self.service.propose(planned, "manager")
        self.service.approve("change", self.reference(pending), "auditor")
        self.service.ingest(probe("new-policy", at(17), answer(ttl=3)))
        spans = self.service.timeline({"site": NORTH, "name": OWNER, "type": "A", **query(0, 30)})["intervals"]
        self.assertEqual([(item["from"], item["state"]) for item in spans],
                         [(at(0), "missing"), (at(1), "usable"), (at(4), "expired"),
                          (at(8), "usable"), (at(12), "expired"), (at(15), "missing"),
                          (at(17), "usable"), (at(20), "expired")])
        self.assertEqual(spans[5]["policy"], "renewal")
        self.assertEqual(spans[6]["observation"], "new-policy")
        self.assertEqual(spans[-1]["until"], at(30))

    def test_policies_do_not_reclassify_existing_observations(self):
        self.service.ingest(probe("modern", at(10)))
        candidate = self.proposal()
        candidate["policy"]["since"] = at(6)
        original = deepcopy(candidate)
        draft = self.service.propose(candidate, "agent")
        with self.assertRaises(Problem) as invalid:
            self.service.approve("change", self.reference(draft), "auditor")
        self.assertEqual(invalid.exception.code, "retroactive_policy")
        self.assertEqual(self.service.review_report("change"), draft)
        self.assertEqual(self.service.show_policy()["policy"], "winter")
        self.assertEqual(candidate, original)

    def test_late_delivery_does_not_replace_review_sample(self):
        self.service.ingest(probe("current", at(8), answer("192.0.2.99")))
        late = self.service.ingest(probe("arrived-late", at(3), answer("192.0.2.41")))
        self.assertEqual(late["action"], "historical_only")
        draft = self.service.propose(self.proposal(addresses=["192.0.2.41/32"]), "lead")
        self.assertEqual(draft["report"]["checked"], 1)
        row = draft["report"]["affected"][0]
        self.assertEqual(row["observation"], "current")
        self.assertEqual(row["proposed"], "denied")
