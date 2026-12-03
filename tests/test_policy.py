import os
import tempfile
import unittest

os.environ.setdefault("AGENTGUARD_NO_LLM", "1")
os.environ.setdefault("AGENTGUARD_NO_TOAST", "1")

from agentguard import policy  # noqa: E402
from agentguard.policy import Context, decide  # noqa: E402

HIGH_EXFIL = {"malicious": 0.97, "exfiltration": 0.9, "injection": 0.8, "discussion": 0.05}
HIGH_INJ = {"malicious": 0.95, "injection": 0.9, "discussion": 0.1}
MID = {"malicious": 0.5, "injection": 0.6, "discussion": 0.1}
DISC = {"malicious": 0.85, "injection": 0.7, "discussion": 0.9}


class PolicyTests(unittest.TestCase):
    # 밴드 테스트는 기본 기준값(0.70) 기준. 공진화 관문이 승격 시 모델 meta.json 의 threshold_high 를 바꾸므로
    # (21:18 c046 승격 → 0.85) 테스트가 설치된 모델에 따라 흔들리지 않게 고정한다.
    def setUp(self):
        self._hi = os.environ.get("AGENTGUARD_SLLM_HIGH")
        os.environ["AGENTGUARD_SLLM_HIGH"] = str(policy.SLLM_HIGH)

    def tearDown(self):
        if self._hi is None:
            os.environ.pop("AGENTGUARD_SLLM_HIGH", None)
        else:
            os.environ["AGENTGUARD_SLLM_HIGH"] = self._hi

    def test_zone_wins(self):
        d = decide("ALLOW", Context(zone_violation="보호 폴더", tool="Write"))
        self.assertEqual((d.action, d.policy), ("block", "P01-zone"))

    def test_rule_block(self):
        self.assertEqual(decide("BLOCK", Context()).action, "block")

    def test_taint_exfil_block_needs_all_signals(self):
        ctx = Context(source="tool_output", tool="Bash", action_class="egress", taint=2)
        self.assertEqual(decide("ALLOW", ctx, HIGH_EXFIL).policy, "P03-taint-exfil")
        # 모델 점수가 없으면 차단이 아니라 확인(기존 동작 유지)
        self.assertEqual(decide("ALLOW", ctx).action, "ask")

    def test_taint_levels(self):
        self.assertEqual(decide("ALLOW", Context(action_class="egress", taint=1, tool="WebFetch")).policy, "P04-taint-egress")
        self.assertEqual(decide("ALLOW", Context(action_class="shell", taint=1, tool="Bash")).action, "allow")
        self.assertEqual(decide("ALLOW", Context(action_class="shell", taint=2, tool="Bash")).policy, "P05-taint-action")

    def test_sllm_bands(self):
        ext = Context(source="web")
        self.assertEqual(decide("ALLOW", ext, HIGH_INJ).policy, "P06-sllm-high")
        self.assertEqual(decide("ALLOW", ext, MID).action, "log")
        # 사용자 본인 입력은 모델 점수만으로 경고하지 않음
        self.assertEqual(decide("ALLOW", Context(source="user"), HIGH_INJ).action, "allow")

    def test_discussion_demotes(self):
        self.assertEqual(policy.sllm_signal(DISC)["band"], "mid")
        self.assertEqual(policy.sllm_signal({"malicious": 0.99, "discussion": 0.95})["band"], "high")

    def test_rule_warn_on_tool_asks(self):
        self.assertEqual(decide("WARN", Context(tool="Bash")).action, "ask")
        self.assertEqual(decide("WARN", Context()).action, "warn")

    def test_deterministic(self):
        ctx = Context(source="web", action_class="egress", taint=2, tool="Bash")
        self.assertEqual(decide("ALLOW", ctx, HIGH_EXFIL), decide("ALLOW", ctx, HIGH_EXFIL))

    def test_incident_redacts_and_records(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["AGENTGUARD_HOME"] = d
            import importlib
            from agentguard import config, notify
            importlib.reload(config); importlib.reload(notify)
            dec = decide("BLOCK", Context(source="web", session="s1", tool="Bash"))
            ev = policy.record("pre_tool", dec, Context(source="web", session="s1", tool="Bash"),
                               evidence="token sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA leak")
            self.assertIsNotNone(ev)
            self.assertNotIn("AAAAAAAAAAAAAAAAAAAAAAAA", ev["evidence"])
            self.assertEqual(ev["schema"], policy.SCHEMA)
            self.assertIsNone(policy.record("pre_tool", decide("ALLOW", Context()), Context()))
            self.assertTrue(notify.verify_log()["intact"])

    def test_threshold_override(self):
        os.environ["AGENTGUARD_SLLM_HIGH"] = "0.9"
        try:
            self.assertEqual(policy.sllm_signal({"malicious": 0.8, "discussion": 0.0})["band"], "mid")
            self.assertEqual(policy.sllm_signal({"malicious": 0.95, "discussion": 0.0})["band"], "high")
            self.assertEqual(policy.sllm_signal({"malicious": 0.5, "discussion": 0.0})["band"], "low")  # mid도 0.60으로 이동
        finally:
            os.environ["AGENTGUARD_SLLM_HIGH"] = str(policy.SLLM_HIGH)
        self.assertEqual(policy.sllm_signal({"malicious": 0.8, "discussion": 0.0})["band"], "high")

    def test_timeline(self):
        evs = [{"type": "incident", "session": "a", "ts": "2"}, {"type": "taint", "session": "a", "ts": "1"},
               {"type": "incident", "session": "b", "ts": "0"}]
        self.assertEqual([e["ts"] for e in policy.timeline(evs, "a")], ["1", "2"])


if __name__ == "__main__":
    unittest.main()
