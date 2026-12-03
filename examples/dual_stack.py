"""值班员用合成记录复查双栈成组确认的完整错峰过程。

流程（全部为本地合成数据，不发起任何网络连接）：

1. 初始化按场站登记了两条获准组合的政策；
2. 先到旧 IPv4（legacy-line 的 A 侧）→ 成组结论为“等待 IPv6”；
3. 新 IPv6（new-line 的 AAAA 侧）错峰到达 → 两族各自合规但分属不同
   获准组合，结论为“组合不适用”，旧 IPv4 单栈依据仍可被 lookup 使用；
4. 新 IPv4（new-line 的 A 侧）到达 → 两族组成同一组，结论确认，
   期限取两侧有效期的交集；
5. 收到不合规 IPv6（超出政策网段）→ “某一类证据无效”，并可复查
   该条记录的出处；恢复合规 IPv6 后重新确认；
6. AAAA 先到期、A 仍有效 → 成组回到“等待”，而旧/新 IPv4 客户端
   仍可用 lookup 查到各自的可用依据；
7. 把成组要求纳入政策审查提案，报告含 groups 重算结果，审批后 verify 通过。

运行：python3 -m examples.dual_stack
"""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys

from examples.lab import (
    BAD_AAAA, DUAL_GROUP, LEGACY_A, LEGACY_COMBO, NEW_A, NEW_AAAA, NEW_COMBO,
    NORTH, OWNER, aaaa_probe, answer, at, dual_policy, group_lookup, lookup, probe,
)
from reel_dns.values import fingerprint


def execute():
    with TemporaryDirectory() as work:
        root = Path(work)
        db = root / "dual.sqlite"
        trail = []

        def call(*args):
            result = subprocess.run([sys.executable, "-B", "-m", "reel_dns", "--db", str(db), *args],
                                    capture_output=True, check=True, text=True, timeout=8)
            return json.loads(result.stdout)

        def document(title, value):
            path = root / (title + ".json")
            path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
            return str(path)

        def group_at(seconds, *, alias=False, by_name=False):
            doc = document(f"group-{seconds}-{alias}-{by_name}.json",
                           group_lookup(seconds, by_name=by_name))
            command = "dual-lookup" if alias else "group-lookup"
            return call(command, doc)["items"][0]

        def note(step, item):
            trail.append({"step": step, "state": item["state"], "reason": item["reason"],
                          "combo": item.get("combo"), "access": item.get("access"),
                          "waiting_for": item.get("waiting_for"),
                          "invalid_families": item.get("invalid_families"),
                          "interval": item.get("interval")})
            return item

        active = call("initialize", document("dual-policy", dual_policy()), "coordinator")

        # 1) 旧 IPv4 先到：只有 A 族证据。
        old_a = probe("ds-old-a", at(1), message=answer(LEGACY_A, ttl=300))
        assert call("ingest", document("old-a", old_a))["action"] == "stored"
        waiting = note("old-ipv4-first", group_at(2))
        assert waiting["state"] == "waiting" and waiting["waiting_for"] == ["AAAA"], waiting

        # 2) 新 IPv6 错峰到达，但属于 new-line，与缓存中的 legacy-line A 不能同组。
        new_aaaa = aaaa_probe("ds-new-aaaa", NEW_AAAA, captured=at(2), ttl=300)
        assert call("ingest", document("new-aaaa", new_aaaa))["action"] == "stored"
        mismatch = note("new-ipv6-cross-combo", group_at(3, alias=True))
        assert mismatch["state"] == "combination_mismatch", mismatch
        assert mismatch["reason"] == "no_approved_combo", mismatch
        assert mismatch["matches"] == {"A": [LEGACY_COMBO], "AAAA": [NEW_COMBO]}, mismatch
        assert mismatch["combo"] is None

        # 旧单栈客户端的 A 依据没有被晚到的 AAAA 覆盖。
        old_client = call("lookup", document("lookup-old-a", lookup(NORTH, 3, host=OWNER, kind="A")))
        assert old_client["items"][0]["state"] == "usable"
        assert old_client["items"][0]["value"]["addresses"] == [LEGACY_A]
        ipv6_basis = call("lookup", document("lookup-aaaa", lookup(NORTH, 3, kind="AAAA")))
        assert ipv6_basis["items"][0]["state"] == "usable"
        assert ipv6_basis["items"][0]["value"]["addresses"] == [NEW_AAAA]

        # 3) 与新 IPv6 同组合的新 IPv4 到达：成组确认，期限取交集。
        new_a = probe("ds-new-a", at(10), message=answer(NEW_A, ttl=300))
        assert call("ingest", document("new-a", new_a))["action"] == "stored"
        confirmed = note("matched-pair", group_at(11, by_name=True))
        assert confirmed["state"] == "confirmed" and confirmed["combo"] == NEW_COMBO, confirmed
        assert confirmed["interval"] == {"from": at(10), "until": at(302)}, confirmed
        assert confirmed["access"] == "granted"

        # 两份记录各自的出处都可复查。
        old_report = call("capture-report", "ds-old-a")
        assert old_report["verdict"]["addresses"] == [LEGACY_A]
        summary = call("packet-summary", "ds-new-aaaa")
        assert summary["integrity"] == "verified" and summary["wire"]["transaction_match"]

        # 4) 已收到不合规 IPv6：明确拒绝会收回该族缓存，成组结论转为证据无效。
        bad_aaaa = aaaa_probe("ds-bad-aaaa", BAD_AAAA, captured=at(20), ttl=30)
        bad_result = call("ingest", document("bad-aaaa", bad_aaaa))
        assert bad_result["verdict"]["status"] == "denied"
        assert bad_result["verdict"]["reason"] == "address_outside_policy"
        assert bad_result["action"] == "withdrawn"
        invalid = note("non-compliant-ipv6", group_at(21))
        assert invalid["state"] == "evidence_invalid", invalid
        assert invalid["invalid_families"] == ["AAAA"], invalid
        invalid_item = call("group-lookup", document("group-invalid-full", group_lookup(21)))["items"][0]
        assert invalid_item["families"]["AAAA"]["state"] == "rejected"
        assert invalid_item["families"]["AAAA"]["reason"] == "address_outside_policy"
        assert invalid_item["families"]["AAAA"]["observation"] == "ds-bad-aaaa"
        assert invalid_item["families"]["A"]["state"] == "positive"

        # 5) 合规 IPv6 恢复（较短 TTL）：重新成组，共同区间以较短一侧为准。
        fixed_aaaa = aaaa_probe("ds-fixed-aaaa", NEW_AAAA, captured=at(25), ttl=60)
        assert call("ingest", document("fixed-aaaa", fixed_aaaa))["action"] == "stored"
        restored = note("restored-pair", group_at(26))
        assert restored["state"] == "confirmed" and restored["combo"] == NEW_COMBO, restored
        assert restored["interval"] == {"from": at(25), "until": at(85)}, restored

        # 错峰的更早采集记录只归档，不替换当前依据。
        late_aaaa = aaaa_probe("ds-late-aaaa", NEW_AAAA, captured=at(5), ttl=60)
        late_result = call("ingest", document("late-aaaa", late_aaaa))
        assert late_result["action"] == "historical_only"
        assert group_at(26)["families"]["AAAA"]["observation"] == "ds-fixed-aaaa"

        # 6) AAAA 先到期、A 仍有效：成组等待；新旧客户端分别查族级依据。
        one_family = note("only-a-remains", group_at(90))
        assert one_family["state"] == "waiting" and one_family["waiting_for"] == ["AAAA"], one_family
        assert group_at(90)["families"]["A"]["state"] == "positive"
        assert group_at(90)["families"]["AAAA"]["state"] == "expired"
        a_view = call("lookup", document("lookup-a-late", lookup(NORTH, 90, kind="A")))["items"][0]
        aaaa_view = call("lookup", document("lookup-aaaa-late", lookup(NORTH, 90, kind="AAAA")))["items"][0]
        assert a_view["state"] == "usable" and a_view["value"]["addresses"] == [NEW_A]
        assert a_view["expires"] == at(310)
        assert aaaa_view["state"] == "expired" and "value" not in aaaa_view

        # 7) 成组要求随政策审查重算：提案报告自带 groups 段，审批后审计一致。
        next_policy = dual_policy(id="dual-next", since=at(0, day=4))
        proposal_doc = {"id": "dual-review", "expected": active["digest"], "policy": next_policy}
        draft = call("propose", document("dual-proposal", proposal_doc), "coordinator")
        group_report = draft["report"]["groups"]
        north_group = next(item for item in group_report if item["site"] == NORTH
                           and item["group"] == DUAL_GROUP)
        assert north_group["state"] == "confirmed", north_group
        assert north_group["interval"] == {"from": at(25), "until": at(85)}, north_group
        proof = document("dual-proof", {"digest": draft["digest"],
                                        "report": fingerprint(draft["report"])})
        approval = call("approve", "dual-review", proof, "reviewer")
        assert approval["state"] == "approved"
        verified = call("verify")
        assert verified["ok"] and verified["issues"] == [], verified

        summary = {"scenario": "dual-stack-staggered-arrival", "trail": trail,
                   "verify_ok": verified["ok"], "verified_events": verified["through"]}
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
        return summary


if __name__ == "__main__":
    execute()
