# SSH 登录 Telegram 通知（旧版 Python，仅供迁移参考）

在每台服务器上运行同一个安装脚本。各台机器可以共用一个 Telegram 机器人和聊天，按服务器名称区分通知。无需中心服务器或开放入站端口，不修改 SSH、PAM 或防火墙配置。

## 一键安装

1. 在 Telegram 联系 [@BotFather](https://t.me/BotFather)，用 `/newbot` 创建机器人，保存 Token。私聊时先向机器人发送 `/start`；群聊时先把机器人加入群并允许它发消息。准备好目标 Chat ID（群组 ID 通常带负号）。
2. 将 `dist/ssh-tg-notify-install.sh` 单独上传到服务器，执行：

```bash
sudo bash ssh-tg-notify-install.sh
```

3. 按提示输入 Token（不回显）、Chat ID、服务器名称。名称留空使用主机名。脚本会检查依赖、发送测试消息，测试成功后保存配置、启动服务并设置开机自启。已是 root 时可省略 `sudo`。
4. 保持当前 SSH 连接，新建一个独立的 SSH 连接，确认收到登录通知。测试消息只验证 Telegram 通信，不验证 SSH 日志来源。

从完整源码目录安装旧版可运行 `sudo bash install-python.sh`。不要与 Rust 版同时运行。修改旧版配置用 `sudo bash ssh-tg-notify-install.sh --reconfigure`。

## 环境要求

| 发行版 | 安装依赖时使用 |
| --- | --- |
| Ubuntu、Debian | apt-get |
| CentOS Stream、RHEL、Rocky Linux、AlmaLinux、Fedora | dnf 或 yum |
| CentOS 7 | yum，需可用的软件源或已装好依赖；该版本已停止维护 |

要求系统使用 systemd、journald 和标准 OpenSSH 服务，具备 Python 3.6+、CA 根证书及访问 `api.telegram.org:443` 的能力。脚本在缺少 Python 或证书时尝试自动安装。不需要 pip。不适用于仅写文本日志、没有 systemd 的容器或 OpenRC 系统。

## 通知范围与隐私

- 通知基于 root 权限的 OpenSSH 进程写入 journal 的 `Accepted` 事件，包含服务器名、用户名、来源 IP 和端口、认证方式及带时区的服务器时间。不发送密码、密钥或完整日志。
- 认证成功不等于进入交互式终端，SFTP、SCP 等新建连接也可能触发；复用已有 SSH 连接不会再次认证。不推送失败、退出或重复的 PAM 会话日志。
- 只监听启动后的新事件。发送异常最多尝试 3 次，不阻塞 SSH 登录。没有持久消息队列，停机期间的事件不补发。
- 配置保存在 `/etc/ssh-tg-notify.json`（`root:ssh-tg-notify`，`0640`），格式见 `config.example.json`。服务用独立账户运行，通过 `systemd-journal` 组读取日志。共用 Token 的机器应处于同一信任范围。

## 运维与排查

```bash
sudo systemctl status ssh-tg-notify
sudo journalctl -u ssh-tg-notify -n 50 --no-pager
sudo systemctl restart ssh-tg-notify
sudo -u ssh-tg-notify /usr/bin/python3 -I /usr/local/lib/ssh-tg-notify/ssh_tg_notify.py --test
```

若收到测试消息但没有登录通知，检查新连接是否在以下日志中产生 `Accepted` 记录：

```bash
sudo journalctl -n 30 --no-pager _UID=0 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth
```

## 测试与打包

```bash
python3 -B -m unittest discover -s tests -v
python3 build_installer.py
bash -n dist/ssh-tg-notify-install.sh
```

单文件安装包只内嵌程序、服务文件和安装脚本，不包含任何本地配置。修改源码后需重新打包。
