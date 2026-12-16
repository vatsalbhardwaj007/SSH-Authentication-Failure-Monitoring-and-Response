import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from io import StringIO
from pathlib import Path

from analyze_ssh import read_failures, report


class DetectionTests(unittest.TestCase):
    def test_sample(self):
        lines = Path(__file__).with_name("sample-auth.log").read_text().splitlines()
        events = read_failures(reversed(lines))
        self.assertEqual(len(events), 6)
        for minutes, expected in [(1, 0), (2, 1)]:
            with self.subTest(minutes=minutes), redirect_stdout(StringIO()) as output:
                report(events, 5, timedelta(minutes=minutes))
                self.assertIn(f"Alerts: {expected}\n", output.getvalue())

    def test_ipv6_public_key(self):
        line = "2026-01-01T00:00:00Z host sshd-session[1]: Failed publickey for user from ::1 port 1234 ssh2"
        self.assertEqual(read_failures([line])[0][1:], ("::1", "user"))
