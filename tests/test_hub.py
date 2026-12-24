import json
import os
import tempfile
import unittest
from unittest.mock import call, mock_open, patch

import ssh_tg_hub as hub


def message(uid, text=None, reply=None, **extra):
    data = {"chat": {"type": "private", "id": uid}, "from": {"id": uid}, "message_id": 123}
    if text:
        data["text"] = text
    if reply:
        data["reply_to_message"] = {"message_id": reply, "text": "💬 访客 9999"}
    data.update(extra)
    return data


class HubTests(unittest.TestCase):
    def setUp(self):
        self.db = hub.open_state(":memory:")
        self.addCleanup(self.db.close)
        self.bot = hub.Hub("123:test", 42, self.db)
        mock = patch("ssh_tg_hub.request")
        self.request = mock.start()
        self.addCleanup(mock.stop)

    def test_interleaved_visitors_receive_only_their_replies(self):
        self.request.side_effect = [{"message_id": n} for n in range(50, 54)]
        self.bot.handle(message(101, "你好"))
        self.bot.handle(message(202, photo=[{}], caption="图"))
        self.bot.handle(message(42, "回复第二位", reply=51))
        self.bot.handle(message(42, reply=50, voice={}))
        calls = self.request.call_args_list
        self.assertEqual([args[1]["chat_id"] for args in calls], [42, 42, 202, 101])
        self.assertIn("访客 101", calls[0][1]["text"])
        self.assertIn("访客 202", calls[1][1]["caption"])
        self.assertEqual(calls[2], call("123:test", "copyMessage", chat_id=202,
                                       from_chat_id=42, message_id=123))

    def test_no_route_for_ssh_alert_or_unquoted_admin_message(self):
        self.bot.handle(message(42, "不转发", reply=789))
        self.bot.handle(message(42, "不转发"))
        for args, kwargs in self.request.call_args_list:
            self.assertEqual(args[1], "sendMessage")
            self.assertEqual(kwargs["chat_id"], 42)
            self.assertIn("未发送", kwargs["text"])

    def test_ignores_groups_and_spoofed_sender(self):
        self.bot.handle(message(42, "hello", chat={"id": -11, "type": "group"}))
        self.bot.handle(message(42, "hello", chat={"id": 202, "type": "private"}))
        self.request.assert_not_called()

    def test_status_is_private(self):
        self.bot.handle(message(101, "/status"))
        self.assertIn("仅限管理员", self.request.call_args[1]["text"])
        self.bot.handle(message(42, "/status"))
        self.assertIn("总控在线", self.request.call_args[1]["text"])

    def test_persists_offset_and_reply_route_without_message_body(self):
        self.request.side_effect = [
            [{"update_id": 9, "message": message(101, "private body")}], {"message_id": 52},
            [{"update_id": 10, "message": message(42, "答复", reply=52)}], {"message_id": 53},
        ]
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "state.sqlite3")
            for _ in range(2):
                db = hub.open_state(path)
                try:
                    hub.Hub("123:test", 42, db).poll()
                    self.assertNotIn("private body", "".join(db.iterdump()))
                finally:
                    db.close()
        calls = self.request.call_args_list
        self.assertEqual(calls[2][1]["offset"], 10)
        self.assertEqual(calls[3][1]["chat_id"], 101)

    def test_expired_route_is_not_forwarded(self):
        self.db.execute("INSERT INTO routes VALUES (51, 101, 1)")
        self.request.side_effect = [[{"update_id": 4, "message": message(42, "hello", 51)}], {}]
        self.bot.poll()
        self.assertEqual(self.request.call_args[1]["chat_id"], 42)

    def test_retry_does_not_acknowledge_pending_message(self):
        self.request.side_effect = [[{"update_id": 7, "message": message(101, "hello")}], hub.Retry(3)]
        with self.assertRaises(hub.Retry):
            self.bot.poll()
        self.assertIsNone(self.db.execute("SELECT * FROM progress").fetchone())

    def test_setup_rejects_webhook_without_removing_it(self):
        config = json.dumps({"bot_token": "123:test", "chat_id": -100, "admin_id": 42})
        self.request.return_value = {"url": "https://example.org/webhook"}
        with patch("builtins.open", mock_open(read_data=config)), patch("sys.argv", ["hub", "--test"]):
            with self.assertLogs(level="ERROR"):
                self.assertEqual(hub.main(), 1)
        self.request.assert_called_once_with("123:test", "getWebhookInfo")


class ApiTests(unittest.TestCase):
    @patch("ssh_tg_hub.telegram_post", return_value=(429, {"parameters": {"retry_after": 8}}))
    def test_long_poll_timeout_and_retry(self, post):
        with self.assertLogs(level="ERROR"), self.assertRaises(hub.Retry) as error:
            hub.request("123:test", "getUpdates", timeout=30)
        post.assert_called_once_with("123:test", "getUpdates", {"timeout": 30}, timeout=40)
        self.assertEqual(error.exception.args[0], 8)
