import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sentinel  # noqa: E402

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def fail(sec, ip="10.0.0.1", user="root"):
    m, s = divmod(sec, 60)
    return f"Nov 30 10:{m:02d}:{s:02d} host sshd[1]: Failed password for {user} from {ip} port 22 ssh2"


def run(lines, threshold=5, window=60):
    return sentinel.detect(sentinel.parse_log(lines, 2026), threshold, window)


class ParseTests(unittest.TestCase):
    def test_failed_password(self):
        e = sentinel.parse_line(fail(1), 2026)
        self.assertEqual((e.kind, e.ip, e.user), ("failed", "10.0.0.1", "root"))

    def test_invalid_user(self):
        e = sentinel.parse_line(
            "Nov 30 10:00:01 host sshd[1]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2", 2026)
        self.assertEqual((e.user, e.ip), ("admin", "1.2.3.4"))

    def test_accepted(self):
        e = sentinel.parse_line("Nov 30 10:00:01 host sshd[1]: Accepted password for bob from 1.2.3.4 port 22 ssh2", 2026)
        self.assertEqual(e.kind, "accepted")

    def test_iso_timestamp(self):
        e = sentinel.parse_line(
            "2026-11-30T10:00:01.123456+01:00 host sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2", 2026)
        self.assertEqual(e.time.hour, 10)

    def test_sshd_session_format(self):
        # OpenSSH 9.8+ (newer Ubuntu/Debian) logs from "sshd-session" instead of "sshd"
        e = sentinel.parse_line(
            "Nov 30 10:00:01 vm sshd-session[42]: Failed password for root from 1.2.3.4 port 22 ssh2", 2026)
        self.assertEqual(e.ip, "1.2.3.4")

    def test_ignores_unrelated_lines(self):
        self.assertIsNone(sentinel.parse_line("Nov 30 10:00:01 host CRON[5]: session opened", 2026))
        self.assertIsNone(sentinel.parse_line("Nov 30 10:00:01 host sshd[1]: Invalid user x from 1.2.3.4 port 22", 2026))


class DetectionTests(unittest.TestCase):
    def test_below_threshold_no_alert(self):
        self.assertEqual(run([fail(s) for s in range(4)]), [])

    def test_at_threshold_alerts(self):
        alerts = run([fail(s) for s in range(5)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].failures, 5)
        self.assertEqual(alerts[0].severity, "MEDIUM")

    def test_outside_window_no_alert(self):
        # 5 failures spread over 80s with a 30s window
        self.assertEqual(run([fail(s) for s in range(0, 100, 20)], window=30), [])

    def test_different_ips_counted_separately(self):
        lines = [fail(s, ip="1.1.1.1") for s in range(3)] + [fail(s, ip="2.2.2.2") for s in range(3)]
        self.assertEqual(run(lines), [])

    def test_success_after_failures_is_high(self):
        lines = [fail(s) for s in range(5)]
        lines.append("Nov 30 10:00:30 host sshd[1]: Accepted password for root from 10.0.0.1 port 22 ssh2")
        self.assertEqual(run(lines)[0].severity, "HIGH")

    def test_one_alert_per_burst(self):
        self.assertEqual(len(run([fail(s) for s in range(20)])), 1)


class SampleLogTests(unittest.TestCase):
    def scan(self, name):
        with open(os.path.join(SAMPLES, name)) as f:
            return sentinel.detect(sentinel.parse_log(f, 2026))

    def test_normal_log_is_quiet(self):
        self.assertEqual(self.scan("auth_normal.log"), [])

    def test_attack_log(self):
        alerts = {a.ip: a for a in self.scan("auth_attack.log")}
        self.assertEqual(set(alerts), {"203.0.113.45", "198.51.100.7"})
        self.assertEqual(alerts["198.51.100.7"].severity, "HIGH")
        self.assertNotIn("192.0.2.99", alerts)  # slow attacker: known limitation


if __name__ == "__main__":
    unittest.main()
