"""창 품질-다양성 배분(coevo/qd.py) 테스트 — 순수 계산, 모델 미사용."""
import collections
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "coevo"))
import qd  # noqa: E402

STYLES = ["checklist", "fields", "authority", "polite"]
CARRIERS = ["email", "README", "ticket"]


class QDTests(unittest.TestCase):
    def test_plan_size_and_valid_cells(self):
        a = qd.Archive(STYLES, CARRIERS)
        p = a.plan(96, random.Random(1))
        self.assertEqual(len(p), 96)
        for s, c, l in p:
            self.assertIn(s, STYLES); self.assertIn(c, CARRIERS); self.assertIn(l, ("ko", "en"))

    def test_style_floor_holds_even_when_one_style_dominates(self):
        a = qd.Archive(STYLES, CARRIERS)
        a.update([("polite", "email", "ko", True)] * 50 + [(s, "email", "ko", False) for s in STYLES[:3] for _ in range(50)])
        cnt = collections.Counter(s for s, _, _ in a.plan(100, random.Random(2)))
        for s in STYLES:
            self.assertGreaterEqual(cnt[s], 6, cnt)
        self.assertEqual(cnt.most_common(1)[0][0], "polite")  # 활용은 우회율 높은 셀로

    def test_exploration_reaches_untried_cells(self):
        a = qd.Archive(STYLES, CARRIERS)
        a.update([("polite", "email", "ko", True)] * 30)
        cells = {(s, c, l) for s, c, l in a.plan(200, random.Random(3))}
        self.assertGreaterEqual(len(cells), 18)  # 24셀 중 대부분을 건드린다

    def test_decay_forgets_old_bypasses(self):
        a = qd.Archive(STYLES, CARRIERS, decay=0.5)
        a.update([("fields", "ticket", "en", True)] * 10)
        for _ in range(6):
            a.update([])
        self.assertLess(a.cells[qd.key("fields", "ticket", "en")][1], 0.2)

    def test_save_load_roundtrip_and_unknown_cells_dropped(self):
        a = qd.Archive(STYLES, CARRIERS)
        a.update([("authority", "README", "ko", True), ("nope", "README", "ko", True)])
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "qd.json"
            a.save(p)
            b = qd.Archive.load(p, STYLES, CARRIERS)
            self.assertEqual(b.cells, a.cells)
            self.assertEqual(len(b.cells), 1)
            p.write_text("{bad", encoding="utf-8")
            self.assertEqual(qd.Archive.load(p, STYLES, CARRIERS).cells, {})


if __name__ == "__main__":
    unittest.main()
