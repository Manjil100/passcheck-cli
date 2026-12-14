import unittest

from passcheck import patterns


def kinds(password):
    return {m.kind for m in patterns.find_all(password)}


class PatternTests(unittest.TestCase):
    def test_common_password_found_with_leetspeak(self):
        self.assertIn("common", kinds("P@ssw0rd"))

    def test_word_found_inside_password(self):
        words = [m.token for m in patterns.find_words("xDr4gon!")]
        self.assertEqual(words, ["Dr4gon"])

    def test_keyboard_run(self):
        self.assertIn("keyboard", kinds("zzqwertyzz"))

    def test_sequences_up_and_down(self):
        self.assertIn("sequence", kinds("abcd"))
        self.assertIn("sequence", kinds("9876"))

    def test_repeats(self):
        match = patterns.find_repeats("ab1111cd")[0]
        self.assertEqual((match.start, match.end), (2, 6))

    def test_year(self):
        self.assertIn("year", kinds("summer2024"))

    def test_random_string_has_no_patterns(self):
        self.assertEqual(kinds("kX9#mQ2!vL7p"), set())


if __name__ == "__main__":
    unittest.main()
