#!/usr/bin/env bash
# Legacy Python edition. Kept for rollback and regression tests only.
set +x
set -euo pipefail

fail() { printf '错误：%s\n' "$1" >&2; exit 1; }

[[ $(uname -s) == Linux ]] || fail '请在目标 Linux 服务器上安装。'
(( EUID == 0 )) || fail '请使用 sudo bash 运行此脚本。'
hub=0
reconfigure=0
for arg in "$@"; do
    case "$arg" in
        --hub) hub=1 ;;
        --reconfigure) reconfigure=1 ;;
        *) fail '可选参数：--hub（额外安装私聊总控）、--reconfigure（重新配置）' ;;
    esac
done
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd -- "$(dirname -- "$0")"
[[ -d /run/systemd/system ]] || fail '要求使用 systemd 启动系统。'
command -v journalctl >/dev/null || fail '未找到 journalctl。'
getent group systemd-journal >/dev/null || fail '未找到 systemd-journal 用户组。'

if [[ ! -x /usr/bin/python3 ]] || ! /usr/bin/python3 -I -c 'import ssl, sys; sys.exit(not ssl.create_default_context().get_ca_certs())' 2>/dev/null; then
    if command -v apt-get >/dev/null; then
        apt-get update
        apt-get install -y python3 ca-certificates
    elif command -v dnf >/dev/null; then
        dnf install -y python3 ca-certificates
    elif command -v yum >/dev/null; then
        yum install -y python3 ca-certificates
    else
        fail '请先安装 python3 和 ca-certificates。'
    fi
fi
/usr/bin/python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 6))' || fail '要求 Python 3.6 或更新版本。'

account=ssh-tg-notify
app=/usr/local/lib/ssh-tg-notify
config=/etc/ssh-tg-notify.json
candidate=$config
hub_unit=/etc/systemd/system/ssh-tg-hub.service
[[ ! -f $hub_unit ]] || hub=1
if [[ ! -s $config || $reconfigure == 1 ]]; then
    [[ -t 0 ]] || exec </dev/tty
    printf '请先在 Telegram 向机器人发送 /start，或将它加入目标群组。\n'
    read -rs -p 'Bot Token（输入不回显）: ' token
    printf '\n'
    read -r -p 'SSH 通知 Chat ID（群组请保留负号）: ' chat
    read -r -p '服务器名称（直接回车使用主机名）: ' name
    candidate=$(mktemp /etc/.ssh-tg-notify.XXXXXXXX)
    trap 'rm -f -- "$candidate"' EXIT
    printf '%s\n' "$token" "$chat" "$name" | /usr/bin/python3 -I -c '
import json, sys
token, chat, name = [line.decode("utf-8").strip() for line in sys.stdin.buffer]
json.dump(dict(bot_token=token, chat_id=chat, server_name=name), sys.stdout, indent=2)
' > "$candidate"
    unset token
else
    printf '沿用现有配置：%s（如需修改，请加 --reconfigure）\n' "$config"
fi
if (( hub )) && [[ ! -f $hub_unit || $candidate != "$config" ]]; then
    [[ -t 0 ]] || exec </dev/tty
    printf '每个机器人只装一台总控。请用管理员账号先私聊机器人发送 /start。\n'
    read -r -p '私聊管理员数字 ID（正整数，不能是群 ID）: ' admin
    [[ $admin =~ ^[1-9][0-9]{0,15}$ ]] || fail '无效的管理员 ID。'
    if [[ $candidate == "$config" ]]; then
        candidate=$(mktemp /etc/.ssh-tg-notify.XXXXXXXX)
        trap 'rm -f -- "$candidate"' EXIT
        install -m 0600 "$config" "$candidate"
    fi
    /usr/bin/python3 -I -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as src:
    data = json.load(src)
data["admin_id"] = int(sys.argv[2])
with open(sys.argv[1], "w", encoding="utf-8") as dest:
    json.dump(data, dest, indent=2)
' "$candidate" "$admin"
fi
printf '正在发送 Telegram 测试消息...\n'
/usr/bin/python3 -IB ssh_tg_notify.py --config "$candidate" --test || fail '测试失败，未替换配置。请检查网络、Token 和 Chat ID。'
if (( hub )); then
    /usr/bin/python3 -IB ssh_tg_hub.py --config "$candidate" --test || fail '总控测试失败，请检查管理员 ID、Webhook 和网络配置。'
fi

if ! id "$account" >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$(command -v nologin)" "$account"
fi
[[ $(id -u "$account") != 0 && $(id -gn "$account") == "$account" ]] || fail '服务账户或用户组冲突。'
install -d -m 0755 "$app"
install -m 0644 ssh_tg_notify.py "$app/ssh_tg_notify.py"
install -m 0644 ssh-tg-notify.service /etc/systemd/system/ssh-tg-notify.service
if (( hub )); then
    if ! id ssh-tg-hub >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$(command -v nologin)" ssh-tg-hub
    fi
    [[ $(id -u ssh-tg-hub) != 0 && $(id -gn ssh-tg-hub) == ssh-tg-hub ]] || fail '总控账户冲突。'
    install -d -o ssh-tg-hub -g ssh-tg-hub -m 0700 /var/lib/ssh-tg-hub
    install -m 0644 ssh_tg_hub.py "$app/ssh_tg_hub.py"
    install -m 0644 ssh-tg-hub.service "$hub_unit"
fi
chown root:"$account" "$candidate"
chmod 0640 "$candidate"
if [[ $candidate != "$config" ]]; then
    mv -f -- "$candidate" "$config"
    trap - EXIT
fi
systemctl daemon-reload
systemctl enable ssh-tg-notify.service
systemctl restart ssh-tg-notify.service
systemctl is-active --quiet ssh-tg-notify.service || fail '服务启动失败，请运行 journalctl -u ssh-tg-notify 查看原因。'
printf '已启动并设为开机自启。请新建一个 SSH 连接验证登录通知。\n'
if (( hub )); then
    systemctl enable ssh-tg-hub.service
    systemctl restart ssh-tg-hub.service
    systemctl is-active --quiet ssh-tg-hub.service || fail '总控启动失败，请检查 journalctl -u ssh-tg-hub。'
    printf '私聊总控已启动。管理员可发送 /status 检查状态。\n'
fi
