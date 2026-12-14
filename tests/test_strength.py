import unittest

from passcheck.strength import check, human_time, pool_size


class StrengthTests(unittest.TestCase):
    def test_empty_password(self):
        result = check("")
        self.assertEqual(result.score, 0)

    def test_common_password_is_very_weak(self):
        self.assertEqual(check("qwerty123").score, 0)

    def test_patterns_lower_the_score(self):
        # Same length, but one is a word plus a year.
        self.assertLess(check("Dragon2024!!").bits, check("kX9#mQ2!vL7p").bits)

    def test_long_random_password_is_very_strong(self):
        self.assertEqual(check("kX9#mQ2!vL7p$Rt8&wZ4").score, 4)

    def test_length_tip_for_short_passwords(self):
        self.assertTrue(any("12 characters" in tip for tip in check("kX9#mQ2!").feedback))

    def test_no_word_warning_for_strong_passphrase(self):
        result = check("locket-pilot-heron-rooster-harbor-reef-canyon-stone")
        self.assertEqual(result.score, 4)
        self.assertFalse(any("dictionary word" in tip for tip in result.feedback))

    def test_word_warning_for_weak_password(self):
        self.assertTrue(any("dictionary word" in tip for tip in check("Dragon2024").feedback))

    def test_pool_size(self):
        self.assertEqual(pool_size("abc"), 26)
        self.assertEqual(pool_size("aB3!"), 95)

    def test_human_time(self):
        self.assertEqual(human_time(0.5), "instantly")
        self.assertEqual(human_time(120), "2 minutes")
        self.assertEqual(human_time(10 ** 20), "more than 1,000 centuries")


if __name__ == "__main__":
    unittest.main()
