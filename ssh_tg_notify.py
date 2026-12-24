"""Forward successful OpenSSH authentications from journald to Telegram."""

import argparse
import http.client
import ipaddress
import json
import logging
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urlencode


CONFIG = "/etc/ssh-tg-notify.json"
# Same-field matches are ORed. Require root's sshd, not a user-supplied syslog tag.
JOURNAL = [
    "journalctl", "--no-pager", "--follow", "--lines=0", "--output=json",
    "_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth",
]
ACCEPTED = re.compile(
    r"^Accepted (\S+) for ([^\r\n]+?) from (\S+) port ([0-9]+) ssh2(?:$|:|\s)"
)


def load_config(path):
    with open(path, encoding="utf-8") as f:
        config = json.load(f)
    if not isinstance(config, dict):
        raise ValueError("Expected a JSON object")
    token = config.get("bot_token")
    chat = str(config.get("chat_id", ""))
    name = config.get("server_name", "")
    if not isinstance(token, str) or not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
        raise ValueError("Invalid bot_token")
    if not re.fullmatch(r"-?[0-9]+|@[A-Za-z0-9_]+", chat):
        raise ValueError("Invalid chat_id")
    if not isinstance(name, str) or len(name) > 128 or (name and not name.isprintable()):
        raise ValueError("Invalid server_name")
    return token, chat, name.strip() or socket.gethostname()


def format_login(line, server):
    try:
        record = json.loads(line)
        if not isinstance(record, dict) or not isinstance(record.get("MESSAGE"), str):
            return None
        match = ACCEPTED.match(record["MESSAGE"])
        if not match:
            return None
        method, user, address, port = match.groups()
        ipaddress.ip_address(address)
        if not user.isprintable() or not 0 < int(port) <= 65535:
            return None
        seconds = int(record["__REALTIME_TIMESTAMP"]) // 1000000
        when = datetime.fromtimestamp(seconds, timezone.utc).astimezone()
    except (KeyError, ValueError, TypeError, OverflowError, OSError):
        return None
    return (
        f"SSH 登录成功\n服务器：{server}\n用户：{user}\n来源 IP：{address}\n"
        f"来源端口：{port}\n认证方式：{method}\n时间：{when.isoformat(sep=' ')}"
    )


def telegram_post(token, method, params, timeout=10):
    body = urlencode(params)
    conn = http.client.HTTPSConnection("api.telegram.org", timeout=timeout)
    try:
        conn.request("POST", f"/bot{token}/{method}", body,
                     {"Content-Type": "application/x-www-form-urlencoded"})
        response = conn.getresponse()
        data = json.loads(response.read())
        if not isinstance(data, dict):
            raise ValueError("Invalid Telegram response")
        return response.status, data
    finally:
        conn.close()


def post_message(token, chat, text):
    return telegram_post(token, "sendMessage", {"chat_id": chat, "text": text})


def send(token, chat, text):
    for attempt in range(3):
        delay = 2 ** attempt
        try:
            status, data = post_message(token, chat, text)
            if status == 200 and data.get("ok") is True:
                return True
            logging.error("Telegram sendMessage failed: HTTP %s", status)
            if status == 429:
                params = data.get("parameters")
                retry = params.get("retry_after") if isinstance(params, dict) else None
                delay = max(1, min(60, retry)) if isinstance(retry, int) else 5
            elif status < 500:
                return False
        except (OSError, http.client.HTTPException, ValueError) as exc:
            # URLs can contain the token. Never log the request or exception text.
            logging.error("Telegram request failed: %s", type(exc).__name__)
        if attempt < 2:
            time.sleep(delay)
    return False


def watch(token, chat, server):
    with subprocess.Popen(JOURNAL, stdout=subprocess.PIPE) as journal:
        logging.info("Watching new SSH logins on %s", server)
        for line in journal.stdout:
            text = format_login(line, server)
            if text and not send(token, chat, text):
                logging.error("Dropped one SSH notification")
    logging.error("journalctl stopped (exit %s)", journal.returncode)
    return 1  # Let systemd restart the listener, even after unexpected EOF.


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=CONFIG)
    parser.add_argument("--test", action="store_true", help="send a test message and exit")
    args = parser.parse_args()
    try:
        token, chat, server = load_config(args.config)
    except (OSError, ValueError) as exc:
        logging.error("Cannot load configuration: %s", exc)
        return 1
    if args.test:
        if not send(token, chat, f"SSH 登录通知测试\n服务器：{server}"):
            return 1
        logging.info("Test message sent")
        return 0
    return watch(token, chat, server)


if __name__ == "__main__":
    sys.exit(main())
