import unittest
from unittest import mock

from passcheck import breach

# Made-up API reply. SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
FAKE_RESPONSE = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:123456\r\n"


class FakeResponse:
    def __init__(self, body):
        self.body = body.encode()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class BreachTests(unittest.TestCase):
    def test_only_prefix_is_sent(self):
        prefix, suffix = breach.split_hash("password")
        self.assertEqual(prefix, "5BAA6")
        self.assertEqual(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8")

    @mock.patch("urllib.request.urlopen")
    def test_found(self, urlopen):
        urlopen.return_value = FakeResponse(FAKE_RESPONSE)
        self.assertEqual(breach.times_breached("password"), 123456)
        sent_url = urlopen.call_args[0][0].full_url
        self.assertTrue(sent_url.endswith("/range/5BAA6"))

    @mock.patch("urllib.request.urlopen")
    def test_not_found(self, urlopen):
        urlopen.return_value = FakeResponse(FAKE_RESPONSE)
        self.assertEqual(breach.times_breached("kX9#mQ2!vL7p"), 0)


if __name__ == "__main__":
    unittest.main()
