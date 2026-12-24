import json
import unittest
from unittest.mock import call, mock_open, patch
from urllib.parse import parse_qs

import ssh_tg_notify as notify


def entry(message):
    return json.dumps({"MESSAGE": message, "__REALTIME_TIMESTAMP": "1700000000000000"}).encode()


class LoginTests(unittest.TestCase):
    def test_keys_and_ipv6(self):
        line = entry("Accepted publickey for deploy from 2001:db8::1 port 52814 ssh2: ED25519 SHA256:abc")
        text = notify.format_login(line, "新加坡-02")
        for value in ["新加坡-02", "deploy", "2001:db8::1", "52814", "publickey", "2023-"]:
            self.assertIn(value, text)
        self.assertNotIn("SHA256", text)

    def test_password_and_pam(self):
        for method in ("password", "keyboard-interactive/pam"):
            line = entry(f"Accepted {method} for root from 192.0.2.4 port 23001 ssh2")
            self.assertIn(method, notify.format_login(line, "server"))

    def test_ignores_other_events_and_bad_input(self):
        for line in [
            entry("Failed password for root from 192.0.2.4 port 22 ssh2"),
            entry("pam_unix(sshd:session): session opened for user root"),
            entry("Accepted password for user from invalid port 1025 ssh2"),
            entry("Accepted password for user from 192.0.2.4 port 99999 ssh2"),
            entry(None), b"[]", b"not JSON",
        ]:
            self.assertIsNone(notify.format_login(line, "server"))

    @patch("ssh_tg_notify.subprocess.Popen")
    @patch("ssh_tg_notify.http.client.HTTPSConnection")
    def test_stream_to_telegram(self, https, popen):
        process = popen.return_value.__enter__.return_value
        process.stdout = [
            entry("Accepted password for admin from 192.0.2.1 port 32345 ssh2"),
            entry("pam_unix(sshd:session): session opened for user admin"),
        ]
        conn = https.return_value
        response = conn.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"ok":true}'
        with self.assertLogs(level="ERROR"):
            self.assertEqual(notify.watch("123:test", "-10001", "北京-01"), 1)
        command = popen.call_args[0][0]
        for flag in ["--lines=0", "_UID=0", "_COMM=sshd", "_COMM=sshd-session"]:
            self.assertIn(flag, command)
        https.assert_called_once_with("api.telegram.org", timeout=10)
        conn.request.assert_called_once()
        method, url, body, _ = conn.request.call_args[0]
        self.assertEqual((method, url), ("POST", "/bot123:test/sendMessage"))
        form = parse_qs(body)
        self.assertEqual(form["chat_id"], ["-10001"])
        self.assertIn("北京-01", form["text"][0])
        self.assertIn("192.0.2.1", form["text"][0])


class ConfigTests(unittest.TestCase):
    @patch("ssh_tg_notify.socket.gethostname", return_value="web-02")
    def test_shared_bot_distinct_servers(self, hostname):
        for name, expected in [("web-01", "web-01"), ("", "web-02")]:
            cfg = {"bot_token": "123:test", "chat_id": -10001, "server_name": name}
            with patch("builtins.open", mock_open(read_data=json.dumps(cfg))):
                self.assertEqual(notify.load_config("config"), ("123:test", "-10001", expected))

    def test_rejects_empty_token(self):
        with patch("builtins.open", mock_open(read_data='{}')):
            with self.assertRaisesRegex(ValueError, "bot_token"):
                notify.load_config("config")


class DeliveryTests(unittest.TestCase):
    @patch("ssh_tg_notify.time.sleep")
    @patch("ssh_tg_notify.post_message")
    def test_retries_transient_errors_without_logging_token(self, post, sleep):
        post.side_effect = [OSError("123:test"), (429, {"parameters": {"retry_after": 3}}),
                            (200, {"ok": True})]
        with self.assertLogs(level="ERROR") as logs:
            self.assertTrue(notify.send("123:test", "42", "login"))
        self.assertNotIn("123:test", str(logs.output))
        self.assertEqual(sleep.call_args_list, [call(1), call(3)])

    @patch("ssh_tg_notify.post_message", return_value=(403, {"ok": False}))
    def test_no_retry_on_permission_error(self, post):
        with self.assertLogs(level="ERROR"):
            self.assertFalse(notify.send("123:test", "42", "login"))
        post.assert_called_once()
