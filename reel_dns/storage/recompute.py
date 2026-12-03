from reel_dns.policy.catalog import check_peer
from reel_dns.policy.decision import RETAINABLE
from reel_dns.storage.advice import signature


class Replay:
    def __init__(self):
        self.entries = {}

    def expected(self, capture, catalog, verdict, captured):
        """按日志顺序以有效证据重建缓存投影。"""
        if catalog is None or verdict.route is None or verdict.status not in (*RETAINABLE, "denied"):
            return "audit_only"
        site = catalog.sites.get(capture.site)
        rule = site.route(capture.question.owner)
        if check_peer(site, rule, capture):
            return "audit_only"
        student = (capture.site, capture.question.owner, capture.question.variant, catalog.id)
        state = "usable" if verdict.status in RETAINABLE and verdict.ttl else "withdrawn"
        limit = captured + verdict.ttl * 1000 if state == "usable" else None
        old = self.entries.get(student)
        digest = signature(verdict.as_json())
        if old is not None:
            _, when, prior_state, previous_limit, former = old
            if when > captured:
                return "historical_only"
            if when == captured:
                if prior_state == "conflict" or prior_state != state or digest != former:
                    self.entries[student] = (capture.id, captured, "conflict", None, digest)
                    return "same_time_conflict"
                if state == "usable" and limit < previous_limit:
                    self.entries[student] = (capture.id, captured, state, limit, digest)
                    return "shorter_lifetime"
                return "equivalent"
        self.entries[student] = (capture.id, captured, state, limit, digest)
        return "stored" if state == "usable" else "withdrawn"

    def materialized(self):
        return {scope: record[:4] for scope, record in self.entries.items()}
