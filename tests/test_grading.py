import unittest

from websentry.grading import (
    calculate_grades,
    category_score,
    grade_worse_than,
    letter_grade,
)
from websentry.models import CHECKS, Finding


def make_finding(check_id, severity=None):
    check = CHECKS[check_id]
    return Finding(
        check_id=check.check_id,
        title=check.title,
        severity=severity or check.severity,
        category=check.category,
        detail="detail",
        fix=check.fix,
    )


class LetterGradeTests(unittest.TestCase):
    def test_boundaries(self):
        cases = {100: "A", 90: "A", 89: "B", 80: "B", 79: "C", 70: "C", 69: "D", 60: "D", 59: "F", 0: "F"}
        for score, expected in cases.items():
            self.assertEqual(letter_grade(score), expected, msg=f"score {score}")

    def test_grade_worse_than(self):
        self.assertTrue(grade_worse_than("B", "A"))
        self.assertFalse(grade_worse_than("A", "B"))
        self.assertFalse(grade_worse_than("B", "B"))
        self.assertTrue(grade_worse_than("F", "C"))
        self.assertFalse(grade_worse_than("A", "A"))


class CategoryScoreTests(unittest.TestCase):
    def test_no_findings_is_perfect(self):
        self.assertEqual(category_score([], "headers"), 100)

    def test_penalties_accumulate_per_category(self):
        findings = [make_finding("WS-HDR-001"), make_finding("WS-HDR-005"), make_finding("WS-HDR-007")]
        # 100 - 25 (high) - 12 (medium) - 5 (low)
        self.assertEqual(category_score(findings, "headers"), 58)
        self.assertEqual(category_score(findings, "cookies"), 100)

    def test_score_never_goes_below_zero(self):
        findings = [make_finding("WS-HDR-001"), make_finding("WS-HDR-002"), make_finding("WS-HDR-005"), make_finding("WS-HDR-006")]
        # 100 - 25 - 12 - 12 - 12 = 39; add two more highs through synthetic findings.
        extra = [make_finding("WS-CNT-001"), make_finding("WS-CNT-002")]
        self.assertEqual(category_score(findings, "headers"), 39)
        self.assertEqual(category_score(extra, "content"), 50)
        many = [make_finding("WS-CNT-001") for _ in range(6)]
        self.assertEqual(category_score(many, "content"), 0)


class OverallGradeTests(unittest.TestCase):
    def test_all_categories_perfect(self):
        grades = calculate_grades([])
        self.assertEqual(grades["overall"], {"score": 100, "letter": "A"})
        for name in ("transport", "headers", "cookies", "content"):
            self.assertEqual(grades["categories"][name]["score"], 100)
            self.assertEqual(grades["categories"][name]["letter"], "A")

    def test_weighted_overall_score(self):
        grades = calculate_grades([make_finding("WS-HDR-001")])
        # headers 75 * 0.40 + 100 * 0.60 = 90
        self.assertEqual(grades["categories"]["headers"]["score"], 75)
        self.assertEqual(grades["categories"]["headers"]["letter"], "C")
        self.assertEqual(grades["overall"], {"score": 90, "letter": "A"})

    def test_transport_critical_penalty(self):
        grades = calculate_grades([make_finding("WS-TLS-004", severity="critical")])
        self.assertEqual(grades["categories"]["transport"]["score"], 55)
        self.assertEqual(grades["categories"]["transport"]["letter"], "F")
        # 0.30*55 + 0.70*100 = 86.5 -> 87
        self.assertEqual(grades["overall"], {"score": 87, "letter": "B"})

    def test_plain_http_caps_overall_grade_at_f(self):
        grades = calculate_grades([make_finding("WS-TLS-001")])
        self.assertEqual(grades["categories"]["transport"]["score"], 75)
        self.assertEqual(grades["overall"], {"score": 50, "letter": "F"})

    def test_downgrade_caps_overall_grade_at_f(self):
        grades = calculate_grades([make_finding("WS-TLS-005")])
        self.assertEqual(grades["overall"]["letter"], "F")
        self.assertEqual(grades["overall"]["score"], 50)

    def test_untrusted_certificate_caps_overall_grade_at_c(self):
        grades = calculate_grades([make_finding("WS-TLS-002")])
        self.assertEqual(grades["categories"]["transport"]["score"], 75)
        self.assertEqual(grades["overall"], {"score": 75, "letter": "C"})

    def test_notes_are_copied_to_categories(self):
        grades = calculate_grades([], {"cookies": "no cookies set", "content": "document is not HTML"})
        self.assertEqual(grades["categories"]["cookies"]["note"], "no cookies set")
        self.assertEqual(grades["categories"]["content"]["note"], "document is not HTML")
        self.assertEqual(grades["categories"]["headers"]["note"], "")


if __name__ == "__main__":
    unittest.main()
