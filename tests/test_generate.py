import string
import unittest

from passcheck.generate import passphrase, random_password


class GenerateTests(unittest.TestCase):
    def test_random_password_has_every_type(self):
        for _ in range(50):
            password, _ = random_password(8)
            self.assertEqual(len(password), 8)
            self.assertTrue(any(c in string.ascii_lowercase for c in password))
            self.assertTrue(any(c in string.ascii_uppercase for c in password))
            self.assertTrue(any(c in string.digits for c in password))
            self.assertTrue(any(c in string.punctuation for c in password))

    def test_no_symbols(self):
        password, _ = random_password(20, symbols=False)
        self.assertTrue(password.isalnum())

    def test_too_short(self):
        with self.assertRaises(ValueError):
            random_password(3)

    def test_passphrase_bits(self):
        phrase, bits = passphrase(8)
        self.assertEqual(len(phrase.split("-")), 8)
        self.assertEqual(bits, 64)  # 256-word list = 8 bits per word


if __name__ == "__main__":
    unittest.main()
