from reel_dns.policy.catalog import load
from reel_dns.protocol.summary import summarize
from reel_dns.storage import availability, evidence, groups as group_view, history, incidents, policies, projection, queries, reviews, timeline
from reel_dns.storage.database import Storage
from reel_dns.values import handle, require, time_now, timestamp


class Service:
    def __init__(self, path, clock=time_now):
        self.database = Storage(path)
        self.clock = clock

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.database.close()

    def _moment(self):
        now = self.clock()
        return now, timestamp(now)

    def initialize(self, document, operator):
        catalog = load(document)
        actor = handle(operator)
        now, _ = self._moment()
        db = self.database
        with db.write():
            original = db.first("SELECT digest FROM policy_sets ORDER BY starts LIMIT 1")
            require(original is None or original["digest"] == catalog.digest,
                    "initial_policy_locked", "初始政策已确认，后续变化需办理审查")
            return policies.register(db, catalog, now, actor)

    def propose(self, document, operator):
        now, _ = self._moment()
        with self.database.write():
            return reviews.propose(self.database, document, handle(operator), now)

    def approve(self, review, document, operator):
        return self._resolve(review, "approved", document, operator)

    def withdraw(self, review, document, operator):
        return self._resolve(review, "withdrawn", document, operator)

    def _resolve(self, review, choice, document, operator):
        now, _ = self._moment()
        with self.database.write():
            return reviews.resolve(self.database, handle(review), choice, handle(operator), now, document)

    def ingest(self, raw):
        now, point = self._moment()
        with self.database.write():
            return evidence.analyze(self.database, raw, now, point)

    def capture_report(self, identifier):
        with self.database.read():
            result = evidence.retrieve(self.database, handle(identifier))
            require(result is not None, "not_found", "无此观察")
            return result

    def packet_summary(self, identifier):
        with self.database.read():
            return summarize(self.database, identifier)

    def review_report(self, identifier):
        with self.database.read():
            draft = reviews.read(self.database, handle(identifier))
            require(draft is not None, "unknown_review", "无此审查")
            return draft

    def show_policy(self, at=None):
        point = None if at is None else timestamp(at)
        with self.database.read():
            doc = policies.current(self.database, point)
            if doc is None:
                return {"policy": None}
            return {"policy": doc.id, "fingerprint": doc.digest, "configuration": doc.document}

    def lookup(self, raw):
        with self.database.read():
            return queries.inventory_status(self.database, raw)

    def group_lookup(self, raw):
        """双栈成组确认：A/AAAA 两类证据必须同属一个获准组合。"""
        with self.database.read():
            return group_view.inventory(self.database, raw)

    # 同一成组查询的兼容入口名称。
    def group_query(self, raw):
        return self.group_lookup(raw)

    def group_status(self, raw):
        return self.group_lookup(raw)

    def dual_lookup(self, raw):
        return self.group_lookup(raw)

    def dual_stack(self, raw):
        return self.group_lookup(raw)

    def dual_stack_lookup(self, raw):
        return self.group_lookup(raw)

    def pair_lookup(self, raw):
        return self.group_lookup(raw)

    def group_confirm(self, raw):
        return self.group_lookup(raw)

    def group_verify(self, raw):
        return self.group_lookup(raw)

    def combo_lookup(self, raw):
        return self.group_lookup(raw)

    def dual_check(self, raw):
        return self.group_lookup(raw)

    def history(self, raw):
        with self.database.read():
            return queries.history(self.database, raw)

    def trends(self, raw):
        with self.database.read():
            return queries.trends(self.database, raw)

    def replay(self, raw):
        with self.database.read():
            return queries.score_replay(self.database, raw)

    def timeline(self, raw):
        with self.database.read():
            return timeline.reconstruct(self.database, raw)

    def matrix(self, raw):
        with self.database.read():
            return availability.compare(self.database, raw)

    def incident_open(self, raw, operator):
        now, _ = self._moment()
        with self.database.write():
            return incidents.create(self.database, raw, handle(operator), now)

    def incident_resolve(self, incident, raw, operator):
        now, point = self._moment()
        with self.database.write():
            return incidents.transition(self.database, incident, raw, handle(operator), now, point)

    def incident_list(self, raw):
        with self.database.read():
            return incidents.page(self.database, raw)

    def logs(self, after=0, limit=25, anchor=None):
        with self.database.read():
            return history.page(self.database, after=after, limit=limit, anchor=anchor)

    def verify(self):
        with self.database.read():
            return projection.verify(self.database)
