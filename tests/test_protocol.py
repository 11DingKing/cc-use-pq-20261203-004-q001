import copy
import struct
import unittest

from examples.lab import EDGE, OWNER, PLAYER, answer, aliases, authority, at, packet, policy, probe, rr
from reel_dns.policy.catalog import load
from reel_dns.policy.decision import decide
from reel_dns.protocol.capture import capture
from reel_dns.protocol.message import Question, parse
from reel_dns.values import Problem, decode, timestamp


class Parsing(unittest.TestCase):
    def test_reads_normal_compressed_a_record(self):
        parsed = parse(answer(), Question(OWNER, "A"))
        self.assertEqual(parsed.transaction, 2041)
        self.assertEqual(parsed.questions, (Question(OWNER, "A"),))
        self.assertEqual(parsed.rcode, 0)
        self.assertFalse(parsed.truncated)
        self.assertTrue(parsed.recursive)
        record = parsed.records[0]
        self.assertEqual((record.owner, record.value, record.section, record.ttl),
                         (OWNER, "192.0.2.41", "answer", 30))

    def test_query_scope_is_taken_from_input_and_wire(self):
        with self.assertRaisesRegex(Problem, "问题不一致"):
            parse(answer(host=PLAYER), Question(OWNER, "A"))
        with self.assertRaisesRegex(Problem, "问题不一致"):
            parse(answer(), Question(OWNER, "AAAA"))
        result = decide(load(policy()), capture(probe("transaction-not-equal", message=answer(token=9))))
        self.assertEqual(result.reason, "transaction_mismatch")
        self.assertEqual(result.status, "denied")
        self.assertEqual(result.addresses, ())

    def test_truncated_normal_reply_is_distinct_from_timeout(self):
        message = packet(flags=0x8380, answers=(rr(OWNER, 1, 30, "192.0.2.41"),))
        parsed = parse(message[:-2], Question(OWNER, "A"))
        self.assertTrue(parsed.truncated)
        self.assertEqual(parsed.records, ())
        trusted = load(policy())
        incomplete = decide(trusted, capture(probe("truncated", message=message[:-2])))
        timeout = decide(trusted, capture(probe("timeout", event="timeout")))
        self.assertEqual(incomplete.status, "incomplete")
        self.assertEqual(incomplete.reason, "reply_truncated")
        self.assertEqual(timeout.status, "unavailable")
        self.assertIsNone(incomplete.ttl)
        self.assertIsNone(timeout.ttl)

    def test_incomplete_response_and_extra_trailing_octet_rejected(self):
        wire = answer()
        with self.assertRaises(Problem) as short:
            parse(wire[:-1], Question(OWNER, "A"))
        self.assertEqual(short.exception.code, "incomplete_record")
        with self.assertRaises(Problem) as extra:
            parse(wire + b"\x00", Question(OWNER, "A"))
        self.assertEqual(extra.exception.code, "unexpected_bytes")
        with self.assertRaises(Problem) as small:
            parse(wire[:9], Question(OWNER, "A"))
        self.assertEqual(small.exception.code, "wire_bounds")

    def test_rejects_bad_reply_class_and_message_count(self):
        wire = answer()
        fake_query = bytearray(wire)
        fake_query[2] &= 0x7F
        with self.assertRaises(Problem) as result:
            parse(bytes(fake_query), Question(OWNER, "A"))
        self.assertEqual(result.exception.code, "response_flags")
        bad_count = bytearray(wire)
        struct.pack_into("!H", bad_count, 4, 2)
        with self.assertRaises(Problem) as result:
            parse(bytes(bad_count), Question(OWNER, "A"))
        self.assertEqual(result.exception.code, "section_counts")

    def test_ipv6_declared_family(self):
        observed = probe("ipv-six", message=answer("2001:db8::5", kind="AAAA"),
                         question={"name": OWNER, "type": "AAAA"})
        outcome = decide(load(policy()), capture(observed))
        self.assertEqual(outcome.addresses, ("2001:db8::5",))
        self.assertEqual(outcome.status, "answer")

    def test_edns_standard_reply_survives_unsupported_version_does_not(self):
        opt = struct.pack("!BHHIH", 0, 41, 1232, 0, 0)
        data = answer(extras=(opt,))
        result = parse(data, Question(OWNER, "A"))
        self.assertEqual(result.records[-1].variant, "OPT")
        self.assertEqual(result.records[-1].section, "additional")
        with self.assertRaises(Problem) as duplicate:
            parse(answer(extras=(opt, opt)), Question(OWNER, "A"))
        self.assertEqual(duplicate.exception.code, "duplicate_opt")

    def test_bounds_noncanonical_metadata_and_duplicate_json(self):
        invalid = probe("bad-wire")
        invalid["message"] += "\n"
        with self.assertRaises(Problem) as report:
            capture(invalid)
        self.assertEqual(report.exception.code, "invalid_base64")
        invalid = probe("invalid-transport", transport="dot")
        with self.assertRaises(Problem) as report:
            capture(invalid)
        self.assertEqual(report.exception.code, "tls_metadata_required")
        with self.assertRaises(Problem) as report:
            decode('{"owner":"first.test","owner":"second.test"}')
        self.assertEqual(report.exception.code, "duplicate_field")
        self.assertEqual(timestamp("2026-12-03T00:00:00.002Z") - timestamp("2026-12-03T00:00:00.001Z"), 1)


class PolicyCases(unittest.TestCase):
    def test_most_specific_suffix_and_boundary_true_name(self):
        options = policy()
        site = options["sites"][0]
        rule = copy.deepcopy(site["rules"][0])
        rule.update(id="player-only", suffix=PLAYER, addresses=["192.0.2.99/32"])
        site["rules"].append(rule)
        config = load(options)
        hit = decide(config, capture(probe("specific", message=answer("192.0.2.99", host=PLAYER),
                                           question={"name": PLAYER, "type": "A"})))
        self.assertEqual(hit.route, "player-only")
        self.assertEqual(hit.addresses, ("192.0.2.99",))
        different = probe("near", question={"name": "not-events.test", "type": "A"},
                          message=answer(host="not-events.test"))
        self.assertEqual(decide(config, capture(different)).reason, "name_not_allowed")

    def test_alias_binds_entire_chain_and_shrinks_positive_lifetime(self):
        trusted = load(policy())
        complete = decide(trusted, capture(probe("proper-alias", message=aliases(ttl=7))))
        self.assertEqual(complete.aliases, (EDGE,))
        self.assertEqual(complete.addresses, ("192.0.2.52",))
        self.assertEqual(complete.ttl, 7)
        unexpected = packet(answers=(rr(OWNER, 5, 10, "mirror.another.test"),))
        self.assertEqual(decide(trusted, capture(probe("outside", message=unexpected))).reason, "alias_outside_policy")
        misdirected = aliases("203.0.113.14")
        self.assertEqual(decide(trusted, capture(probe("wrong-address", message=misdirected))).reason,
                         "address_outside_policy")

    def test_negative_meaning_requires_proof_and_ttl_limits(self):
        catalog = load(policy())
        nx = packet(flags=0x8183, authorities=(authority(minimum=8),))
        empty = packet(authorities=(authority(minimum=20),))
        not_found = decide(catalog, capture(probe("nxdomain", message=nx)))
        no_records = decide(catalog, capture(probe("nodata", message=empty)))
        self.assertEqual((not_found.status, not_found.ttl, not_found.authoritative_zone),
                         ("nxdomain", 8, "events.test"))
        self.assertEqual((no_records.status, no_records.ttl), ("nodata", 15))
        unrelated = packet(flags=0x8183, authorities=(authority(owner="other.test"),))
        outside = decide(catalog, capture(probe("unrelated", message=unrelated)))
        self.assertEqual(outside.reason, "negative_unproved")
        self.assertIsNone(outside.ttl)

    def test_dot_identity_and_network_membership_are_separate(self):
        catalog = load(policy())
        required = dict(resolver="secure", endpoint="198.51.100.8", transport="dot")
        valid = probe("secure", **required, tls={"name": "secure.events.test", "verified": True})
        self.assertEqual(decide(catalog, capture(valid)).status, "answer")
        invalid = {**valid, "tls": {"name": "mirror.events.test", "verified": True}}
        self.assertEqual(decide(catalog, capture(invalid)).reason, "tls_evidence_mismatch")
        disabled = {**valid, "tls": {"name": "secure.events.test", "verified": False}}
        self.assertEqual(decide(catalog, capture(disabled)).reason, "tls_evidence_mismatch")
        changed = {**valid, "endpoint": "198.51.100.9"}
        self.assertEqual(decide(catalog, capture(changed)).reason, "resolver_address_mismatch")
