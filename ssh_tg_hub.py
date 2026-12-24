"""Single Telegram long-polling worker; never reads the SSH journal."""

import argparse
import http.client
import json
import logging
import os
import sqlite3
import sys
import time

# The unit runs Python in isolated mode. Only import from the installed code directory.
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from ssh_tg_notify import CONFIG, load_config, telegram_post


MEDIA = ("photo", "video", "voice", "audio", "document", "animation")
DAY = 86400


class Retry(Exception):
    """Keep the current update unacknowledged while Telegram is unavailable."""


def request(token, method, **params):
    try:
        status, data = telegram_post(token, method, params, timeout=40 if method == "getUpdates" else 10)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        logging.error("Telegram %s: %s", method, type(exc).__name__)
        raise Retry(5) from None
    if data.get("ok") and status == 200:
        return data["result"]
    logging.error("Telegram %s: HTTP %s", method, status)
    if status == 409:
        logging.error("Check for another polling instance or active webhook")
    if status == 429:
        delay = (data.get("parameters") or {}).get("retry_after", 5)
        raise Retry(max(1, delay))
    if status >= 500 or method == "getUpdates":
        raise Retry(10)
    return None


def open_state(path):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS routes (mid INTEGER PRIMARY KEY, visitor INTEGER, created INTEGER)")
    db.execute("CREATE TABLE IF NOT EXISTS progress (id INTEGER PRIMARY KEY, next_id INTEGER, updated INTEGER)")
    return db


class Hub:
    def __init__(self, token, owner, db):
        self.token = token
        self.owner = owner
        self.db = db

    def tell(self, chat, text):
        return request(self.token, "sendMessage", chat_id=chat, text=text, disable_web_page_preview=True)

    def handle(self, message):
        chat = message.get("chat", {})
        sender = message.get("from", {})
        uid = sender.get("id")
        if (chat.get("type") != "private" or not uid or uid != chat.get("id")
                or sender.get("is_bot") or message.get("via_bot")):
            return
        text = message.get("text", "")
        command = text.partition(" ")[0].partition("@")[0]
        admin = uid == self.owner
        if command in ("/start", "/help"):
            hint = ("请使用 Telegram 的「回复」功能回复访客消息。/status 查看总控状态。"
                    if admin else "发送文字、图片、语音或文件与管理员联系。消息和你的用户 ID 将转给管理员。")
            self.tell(uid, hint + "\n/id 查看自己的数字 ID。")
            return
        if command == "/id":
            self.tell(uid, f"你的 ID：{uid}")
            return
        if command == "/status":
            if admin:
                count = self.db.execute("SELECT COUNT(DISTINCT visitor) FROM routes").fetchone()[0]
                self.tell(uid, f"私聊总控在线\n近 30 天访客：{count}\nSSH 登录提醒由各服务器独立发送。")
            else:
                self.tell(uid, "此命令仅限管理员。")
            return
        if not text and not any(kind in message for kind in MEDIA):
            self.tell(uid, "暂不支持该消息类型，请发送文字、图片、语音、视频或文件。")
            return
        if admin:
            # Only a message ID returned by Telegram for an actual relay is routable.
            # Never trust quoted text, forwarded headers, or a user-supplied recipient.
            mid = message.get("reply_to_message", {}).get("message_id")
            row = self.db.execute("SELECT visitor FROM routes WHERE mid=?", (mid,)).fetchone()
            if not row:
                self.tell(uid, "未发送。请直接回复 30 天内的访客消息，不能回复 SSH 提醒。")
                return
            result = request(self.token, "copyMessage", chat_id=row[0], from_chat_id=uid,
                             message_id=message["message_id"])
            if not result:
                self.tell(uid, "回复未送达，用户可能已屏蔽机器人。")
            return

        label = f"💬 访客 {uid}"
        if sender.get("username"):
            label += " @" + sender["username"]
        content = label + "\n" + (text or message.get("caption", ""))
        if len(content) > (4096 if text else 1024):
            self.tell(uid, "消息或说明过长，未转发，请分段发送。")
            return
        if text:
            result = self.tell(self.owner, content)
        else:
            result = request(self.token, "copyMessage", chat_id=self.owner, from_chat_id=uid,
                             message_id=message["message_id"], caption=content)
        if result:
            self.db.execute("INSERT OR REPLACE INTO routes VALUES (?, ?, ?)",
                            (result["message_id"], uid, int(time.time())))
        else:
            self.tell(uid, "未送达管理员，请稍后重试。")

    def poll(self):
        now = int(time.time())
        # Telegram can randomize update IDs after a week without updates.
        row = self.db.execute("SELECT next_id FROM progress WHERE id=1 AND updated>?",
                              (now - 6 * DAY,)).fetchone()
        updates = request(self.token, "getUpdates", timeout=30, offset=row[0] if row else 0,
                          allowed_updates='["message"]')
        with self.db:
            self.db.execute("DELETE FROM routes WHERE created<?", (now - 30 * DAY,))
        for update in updates:
            with self.db:
                self.handle(update.get("message", {}))
                self.db.execute("INSERT OR REPLACE INTO progress VALUES (1, ?, ?)",
                                (update["update_id"] + 1, now))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=CONFIG)
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    try:
        token, _, _ = load_config(args.config)
        with open(args.config, encoding="utf-8") as config:
            owner = int(json.load(config).get("admin_id", 0))
        if not 0 < owner < 2 ** 52:
            raise ValueError
    except (OSError, ValueError, TypeError):
        logging.error("配置错误，请检查机器人配置及管理员数字 ID。")
        return 1
    if args.test:
        try:
            info = request(token, "getWebhookInfo")
            if info is None or info.get("url"):
                logging.error("无法使用长轮询，请确认机器人未启用 Webhook。")
                return 1
            result = request(token, "sendMessage", chat_id=owner, text="私聊总控测试：请直接回复访客消息。")
            return 0 if result else 1
        except Retry:
            return 1
    bot_id = token.split(":", 1)[0]
    hub = Hub(token, owner, open_state(f"relay-{bot_id}-{owner}.sqlite3"))
    while True:
        try:
            hub.poll()
        except Retry as error:
            time.sleep(error.args[0])


if __name__ == "__main__":
    sys.exit(main())
