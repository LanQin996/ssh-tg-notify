# SSH-TG Notify · Rust Edition 1.20.2

[版本变更](CHANGELOG.md) · [验证记录](VERIFICATION.md)

**新分机**：在 HTTPS 面板添加分机，选择「复制验签安装命令」。无需预装 CLI 或公钥。支持主控缓存、自定义镜像和 GitHub，常规源均失败后才尝试 ghfast.top。包含一次性码的命令不要转发，执行前请核对[独立引导摘要和信任说明](CERTIFICATES.md)。

**本机管理菜单**：新版验签安装包安装后，在分机执行 `sudo lanqin` 或 `sudo lanqin-node`。若已有 DNS 主控同名命令，安装器保留原命令，只使用 `lanqin-node`。[菜单、直接命令与旧分机升级](CERTIFICATES.md#local-cli)。

**LanQin-DNS 联动**：使用[证书分机安装与恢复指南](CERTIFICATES.md)中的独立签名包。新机可同时配对，已有 SSH 分机可单独增装；旧版在线安装命令仅用于信任 Hub 的 SSH 模式。

多台 Linux 服务器共用一个 Telegram 机器人。每台机器运行 **Agent** 读取 OpenSSH 认证成功日志；一台机器运行 **Hub**，负责分机配对、30 天登录记录、通知投递和双向私聊。只有 Hub 持有 Bot Token。可用本地 CLI 管理，也可按需启用内嵌的 Vue 公网面板。Telegram 里的管理员按钮只处理访客私聊，不提供远程 Shell 或服务器管理命令。

**推荐方式：Docker 主控 + 原生分机。** 主控只需 [compose.yml](compose.yml) 和 [docker-hub.sh](docker-hub.sh)，默认从 GHCR 在线拉取 `ghcr.io/lanqin996/ssh-tg-notify:latest`。分机仍从面板复制一条命令，**不需要 Docker**。不要在同一台机器同时运行 Docker 和 systemd 两套主控。

```bash
mkdir -p ssh-tg-docker && cd ssh-tg-docker &&
base=https://github.com/LanQin996/ssh-tg-notify/releases/latest/download &&
curl -fsSLO "$base/compose.yml" && curl -fsSLO "$base/docker-hub.sh" &&
sudo bash docker-hub.sh
# 若本机已装 systemd 主控，改用 sudo bash docker-hub.sh --migrate-systemd
```

以上是终端向导方式，后续在原目录运行 `sudo bash docker-hub.sh --update` 备份后重建。也可以在**新部署**中直接 `docker compose up -d`，在终端获取一次性初始化码，打开 HTTPS 面板完成设置。两种方式使用不同的数据目录，不要混用。当前源码尚未发布到镜像时，请按 [Docker 部署说明](DOCKER.md) 从源码构建。

**升级前同步代理规则**：[Nginx](deploy/nginx.conf) / [Caddy](deploy/Caddyfile) 需放行 `/ui-api/setup`、`/ui-api/setup/finish`、`/ui-api/bot`、`/ui-api/system`、`/ui-api/apps` 和 `/ui-api/nodes/{id}/policy`。从 1.11.6 升级时，请同步 Nginx 的 `location = /ui-api/apps`，仅该接口的请求体上限改为 64 KiB，避免批量授权返回 413。检查配置后重载反代。测试机器人可能连续访问 Telegram 四次；示例将管理接口的反代读取超时设置为 65 秒。

**从 1.18 或更早版本升级**：如果使用 Nginx 管理面板，按 [反代示例](deploy/nginx.conf) 增加精确匹配的 `location = /ui-api/settings` 并设置 `client_max_body_size 192k`，再检查并重载 Nginx。否则批量保存登录策略可能返回 413。不要放宽其他管理接口和分机接口的请求上限。

**可以先启动，后配 Telegram。** 全新安装时，在 Bot Token 提示处直接回车即可跳过管理员 ID 和 Chat ID。Hub 仍支持分机配对、心跳、30 天登录记录和可选管理面板，不连接 Telegram。此时收到的登录标为「仅记录」，绑定后不补发。稍后在主控上选择对应命令，按提示输入机器人信息即可，脚本会备份配置并重启主控，无需重新配对分机。

```bash
sudo bash docker-hub.sh --setup-bot   # Docker，配置后可用 --check 测试
sudo bash install.sh --setup-bot      # 原生 systemd，自动测试后生效
```

Docker 版默认只跑 Hub，不挂载宿主机日志或 Docker 套接字。全新部署若需监控主控自身 SSH，请在宿主机也执行一次分机接入命令。文中 `install.sh --hub`、直接运行 Hub CLI 及 systemd 更新命令只适用于原生方式；Docker 用户请使用 `docker-hub.sh` 和 `docker compose exec -T hub ssh-tg-hub …`。

**从 1.3 升级**：在总控解压新包，进入 `ssh-tg-notify/` 运行 `sudo env SSH_TG_RELEASE_DIR="$PWD" bash install.sh --update`。刷新页面后，新增或重新发码的分机默认勾选「自动启用 Fail2ban」。已安装的主机不会被远程改动；如需为旧机补加防护，只需将本版 `install.sh` 复制到相应主机，运行 `sudo bash install.sh --harden`，不用重新配对。

从 1.2 或更早升级时，若用了旧版反代白名单，请将本包 `deploy/` 下对应示例的管理 API 规则同步到反向代理，验证并重载，放行 `/ui-api/settings`、`/ui-api/visitors` 和 `/ui-api/visitors/{数字ID}/moderate`。新界面出现 404 时优先检查这里。

```text
分机 Agent ── HTTPS 443 ── Nginx / Caddy ── 127.0.0.1:8787 ── Hub ── Telegram
本机 Agent ─────────────── 127.0.0.1:8787 ────────────────────┘  └── SQLite
```

## 1. 准备

- **x86_64 或 ARM64 Linux**。Docker 方案仅主控需要 Docker Engine 和 Compose v2。分机使用 systemd、journald、OpenSSH，支持从日志读取 `Accepted` 事件，不需要 Docker。目标系统包括 Ubuntu、Debian、CentOS 7 / Stream、Rocky、AlmaLinux、RHEL。Hub 与 Agent 不依赖 Python、Rust 编译环境或外部数据库。独立的 Fail2ban 服务会通过系统包管理器安装其自身依赖（包括 Python 及 systemd 绑定）。CentOS 7 已停止维护，可能没有可用的 Fail2ban 包。
- **架构选择**：发行文件按 `x86_64`、`aarch64` 命名，分别对应 Docker 的 `amd64`、`arm64`。跨架构接入请使用新版验签安装命令并更新代理的分机下载白名单。旧版仅 SSH 命令从主控下载同架构 Agent，不用于异构分机。签名包、引导文件和镜像需要正式发布后才能从公开源获取，普通代码推送不发布。
- **总控**：准备专用域名、有效 HTTPS 证书及 Nginx 或 Caddy。仅反代对外开放 HTTPS（默认 443），两种部署的宿主机上游均为 `127.0.0.1:8787`。配置机器人后总控需能访问 `api.telegram.org:443`；启用访客私聊或面板时，总控和浏览器还需能访问 `challenges.cloudflare.com:443`。分机只主动访问总控，不开放入站端口。请同步服务器和手机时间。
- **Telegram（可选）**：通过 [@BotFather](https://t.me/BotFather) 的 `/newbot` 创建独立机器人，管理员先私聊发送 `/start`。准备 Bot Token、管理员个人数字 ID 和 SSH 提醒的 Chat ID（可与管理员 ID 相同，群组 ID 保留负号）。若发到群组，需先将机器人加入并授权发送消息。不要把私密提醒发给不受信任的群组。
- 同一个 Bot Token 只能由一台 Hub 长轮询。安装检查不会删除现有 Webhook。原生主控配置机器人时发送测试消息；Docker 主控配置后可运行 `sudo bash docker-hub.sh --check` 实际测试投递。

## 2. 安装

### 备选：使用原生 systemd 发行包

只在**总控服务器**解压整合包并进入 `ssh-tg-notify/`，目录中应有 `install.sh`、`SHA256SUMS` 和两个 `*.tar.gz` 子包。分机无需上传文件，直接使用下方的一键安装命令。

```bash
# 仅在一台服务器执行；默认同时安装本机 Agent
sudo bash install.sh --hub
```

脚本交互式读取总控域名、可选的 Telegram 配置和本机名称，初始化数据库、创建隔离服务账户并配置开机自启。新装时 Token 留空即跳过 Telegram 验证；从 Python 迁移时留空仍沿用旧配置。不修改代理或 SSH/PAM 配置。新装默认尝试启用下方的 SSH Fail2ban 规则；只安装通知服务可用 `sudo bash install.sh --hub --no-hardening`。源码版不自带发布仓库地址。

首次安装询问是否启用公网管理面板时，**直接回车默认不开启**，随后可单独设置私聊 Turnstile。启用面板则自动复用其密钥，无需重复填写。**未配置任何 Turnstile 密钥时暂停访客转发**，SSH 提醒、管理员回复及本地管理不受影响。Vue 页面编译进 Hub，运行时无需 Node.js 或单独托管静态文件。

### 通过 GitHub Release 在线安装

发布后将 `OWNER/REPO` 替换为实际仓库名。Release 中的脚本已自动写入仓库名，在线下载用 `curl` 和系统 CA 证书。建议先检查脚本再以 root 运行。

```bash
REPO=OWNER/REPO
curl -fL --proto '=https' --proto-redir '=https' "https://github.com/$REPO/releases/latest/download/install.sh" -o install.sh
sudo bash install.sh --hub        # 分机改用 --agent
```

如从源码运行安装脚本，使用 `sudo env SSH_TG_REPO=OWNER/REPO bash install.sh --hub`。可用 `SSH_TG_VERSION=v1.0.0` 固定版本。校验文件能检测损坏，不代替对发布方的信任。

### 配置总控域名与反向代理

选择 [Nginx 示例](deploy/nginx.conf)（放入总控专用 HTTPS `server`，替换默认 `location /`）或 [Caddy 示例](deploy/Caddyfile)（替换示例域名）。两者都只代理已知路径。仅用 CLI 管理时可以不代理 `/ui-api/`，但访客验证仍需转发根路径。

| 路径 | 用途与代理要求 |
| --- | --- |
| `/`、`/?verify` | 管理登录页及 Telegram 访客验证页。转发 GET 和 POST，保留查询参数、Host、Origin 和 Hub 动态 CSP；禁用缓存，勿注入脚本或额外的全站禁止嵌入规则。 |
| `/ui-api/…` | 管理面板同源接口，保留原始 Host、Origin、Cookie 和 Set-Cookie。访客验证不会颁发管理 Cookie。 |
| `/api/v1/enroll`、`/api/v1/heartbeat`、`/api/v1/events` | 分机配对、心跳和上报，保留 `Authorization`。不要对这些路径设置 Turnstile、Cloudflare 浏览器挑战或交互登录拦截。 |
| `/health` | 可公开的健康检查，不返回分机或登录信息。 |

总控外部地址 `public_url` 必须是 HTTPS 根地址，如 `https://notify.example.com:8443`。浏览器和代理需使用相同域名和端口，不能用 IP、别名或子目录代替。不要把 `Host` 改为上游地址，也不要把来自其他站点的 `Origin` 重写为合法值。反向代理和 CDN 都应**绕过缓存**，不要记录请求体、凭证、Cookie 或包含用户/IP 筛选条件的完整查询串。不要叠加会阻止 Turnstile 或每次请求的 CSP nonce 的策略。可在入口对 `/ui-api/login` 按来源限流。

用 `nginx -t` 或 `caddy validate --config /etc/caddy/Caddyfile` 检查完整配置，重载对应服务后验证：

```bash
curl -fsS https://notify.example.com/health   # 改为自己的域名，预期 {"ok":true}
sudo /usr/local/bin/ssh-tg-hub status
sudo /usr/local/bin/ssh-tg-hub node add 香港-01
```

最后一条命令输出的最后一行就是分机的一键安装命令。也可以直接在面板创建分机，无需重复添加。

### 一条命令安装分机（推荐）

1. 在 **分机管理 → 添加分机** 填写名称，保留或取消「自动启用 Fail2ban」，点击 **生成安装命令 → 复制安装命令**。重新生成命令时也可以选择，两种方式都不需要在目标机再作选择。
2. 打开目标 Linux 服务器的终端，**粘贴整行并回车一次**。脚本自动下载并校验 Agent、配对、安装 systemd 服务和设置开机自启。无需填写总控地址、配对码或机器人 Token，无需访问 GitHub。root 直接执行，普通用户可能需要输入系统 sudo 密码。
3. 回到总控查看分机在线状态。命令有效期 **10 分钟、仅限一次**，过期可在待配对分机菜单中重新生成。已配置的机器会拒绝自动覆盖。命令含短期配对码，可能进入终端历史，请勿分享或写入共享日志。

分机需有 Bash、curl 或 wget、系统 CA 证书和标准 Linux 工具。下载复用现有 `GET /api/v1/enroll?file=…`，配对仍用 `POST /api/v1/enroll`。现有示例反代不需新增路径，请允许 GET 和 POST、透传查询参数并禁用缓存。只允许下载通用安装脚本、Agent 压缩包和其校验值，不提供任何配置或总控程序。升级总控时会同步更新可供下载的分机包。

**从 1.0 升级**：只需在总控解压新版整合包，进入新目录运行 `sudo env SSH_TG_RELEASE_DIR="$PWD" bash install.sh --update`，刷新面板后生成新的命令即可。旧分机不用重新安装。

### SSH 防护：Fail2ban

**默认策略**：同一来源 IP 在 600 秒内被 Fail2ban 的 `sshd` 过滤器记为失败 5 次，临时封禁该来源访问 SSH TCP 端口 600 秒。识别 systemd 的 SSH 监听套接字或 `sshd -T` 输出中的实际端口，包括非 22 端口。只监听本机 journal，不将失败登录明细上报给总控。回环地址例外，不自动永久放行当前公网 IP。多人共用同一出口 IP 时会共同计数。

- 仅在全新安装 Hub 或 Agent 成功后自动尝试，先完成配对和通知服务部署，再安装独立防护。已有服务或自定义规则会保留，不重启其他人的 Fail2ban。升级、重复部署、换绑、重置面板和卸载通知程序均不会自动增删防护。
- 发行包只包含通知程序。安装 Fail2ban 使用目标机已配置的软件源：Ubuntu/Debian 用 `apt-get`，EL 系统用 `dnf` 或 `yum`，通常需预先配置系统版本对应的 EPEL。不会自动添加第三方源。离线服务器需有本地软件源，或选择跳过。
- 使用现有 firewalld（已启动时）、nftables 或 iptables 动作；无可用工具时尝试安装 nftables 软件包。不禁用密码登录、不改 root 登录权限、不修改 SSH 端口、不重启 sshd，不清空防火墙或修改默认策略。
- 新启用时会检查配置和运行时端口、阈值、服务及自启状态。若无法确认端口、软件源不可用、存在配置冲突或服务未启动，脚本会明确告警，撤回本次未成功启用的受管规则；已装软件包保留。**通知服务安装成功不代表防护一定已生效**，请查看安装输出并在目标机核对状态。

在目标主机上使用当前版本脚本，以下三项不需要配对码、Bot Token 或通知程序压缩包：

```bash
sudo bash install.sh --harden              # 单独安装或检查已有防护
sudo bash install.sh --hardening-status    # 检查运行中的 sshd jail
sudo bash install.sh --undo-hardening      # 只撤回本脚本管理的防护
```

如一键安装后主机上没有保留脚本，可直接运行 `sudo fail2ban-client status sshd`。使用 CLI 生成不加固的分机命令时，在 `node add 名称` 或 `node pair 编号` 后加 `--no-hardening`。手动安装可用 `sudo bash install.sh --agent --no-hardening`。

受管文件为 `/etc/fail2ban/jail.d/99-ssh-tg-notify.local`，校验记录为 `/etc/ssh-tg/fail2ban.sha256`。若文件被手动修改，或加入了其他自定义 jail，自动撤销将拒绝操作，以免破坏现有防护。撤销不卸载 Fail2ban 软件包。修改 SSH 端口后应重新检查防护端口。请保留已有 SSH 会话或控制台通道，用新的正常连接验证，避免反复试错触发误封。

### 手动配对（备用）

如需手动安装，展开面板中的「手动配对」，在目标机上传安装脚本、校验文件和 Agent 子包，运行：

```bash
sudo bash install.sh --agent
```

输入总控 HTTPS 根地址和配对码。分机通过 HTTPS 换取独立凭证；本机 Agent 则由 Hub 本地直接签发，仅访问 `http://127.0.0.1:8787`。配对成功后新建一条独立 SSH 连接，检查 Telegram 与 `sudo ssh-tg-hub logs`。复用已有连接不会产生新认证。

## 3. 公网管理面板（可选）

前端使用 Vue 3、TypeScript 和 [shadcn-vue](https://www.shadcn-vue.com/)（[shadcn/ui](https://github.com/shadcn-ui/ui) 的 Vue 实现）。构建结果内嵌在 Rust 总控中，无需另行配置前端站点。

### 初始化与登录

1. 在 [Cloudflare Turnstile 控制台](https://dash.cloudflare.com/?to=/:account/turnstile) 创建正式站点，允许总控的准确主机名（例如 `notify.example.com`，不含协议、端口或路径）。准备同一站点的 **Site Key** 和 **Secret Key**，不要使用测试密钥。前端设置 `action=login`，Hub 通过 Siteverify 验证结果、域名和动作。Secret Key 只交给总控，不放进前端代码。
2. 若首次安装已选 `y`，直接按终端提示操作。否则在**已安装总控的机器**上通过可信交互式终端执行下面的命令。旧版需先升级，不要直接调用底层凭据写入命令。

```bash
sudo bash install.sh --setup-admin
```

3. 输入并确认一个独立的 12～128 字符密码，再输入 Site Key 与 Secret Key。用支持 TOTP 的身份验证器扫描终端二维码或手动录入密钥，输入当前 6 位动态码确认。请妥善保管密钥，不要截屏或将终端输出写入共享日志。
4. 打开总控的 HTTPS 根地址，用**密码 + 身份验证器动态码**登录，并完成 Turnstile 人机验证。Turnstile 不代替第二因素。每个已用的动态码时间步只可登录一次，需再次登录时等待下一个 30 秒动态码。

登录后可查看分机在线状态、今日登录数（北京时间）、24 小时趋势、待发送数，按分机、用户、来源 IP、时间范围和投递状态筛选记录。可创建分机、为尚未配对的分机补发配对码、重命名或撤销分机。配对码只交给目标分机，补发后旧码失效。

使用完毕点击**退出登录**，使当前会话失效并清除 Cookie。会话最多持续 8 小时，Hub 重启会使所有会话失效。面板与 Telegram 管理员身份独立，不接受 Bot Token、Telegram ID 或分机凭证代替密码。

### 通知中心、系统设置与数据管理

**让访客消息与运维通知分开**：沿用一个机器人，无需重新配对分机。默认不开启消息路由，升级后仍按原 Chat ID 投递。

1. 创建仅限可信成员的 Telegram 私有群组，启用话题并邀请机器人，允许它发送消息。可创建「重要告警」「SSH 登录」「SSL 证书」「域名管理」「每日汇总」五个话题。所有群成员均可能看到登录来源 IP、用户名和证书域名；话题不是访问权限边界。
2. 在「通知中心 → Telegram Bot → 修改配置」保留个人管理员 ID，通知 Chat ID 改为群组负数 ID，验证并保存。管理员转发和回复始终走私聊，群组不能代替管理员回复访客。若群组 ID 已正确，无需重新填写 Token。
3. 在「消息路由 → 配置路由」勾选启用。复制话题内消息链接，例如 `https://t.me/c/123456/42/100` 中话题 ID 为 `42`，不是消息 ID `100`。填 `0` 发送到群组默认会话，不传 `message_thread_id`。重复使用同一话题 ID 即可把多类消息放在一起。
4. 默认普通登录、部署成功和证书组件接入/恢复按 60 秒合并静音，异常登录、分机离线、证书失败等实时推送。可单独切换实时、合并、仅日报、仅后台记录（只累计次数）、关闭通知（不累计）。启用路由后 Telegram 使用这里的合并策略；其他渠道保留原规则。全局/分机开关和普通登录免打扰仍优先。跨节点合并只合并同类消息，窗口 10–3600 秒，长消息分批发送。重要消息建议保留实时推送。
5. 日报默认 UTC+08:00 每日 22:00，可改为其他固定时差及时间。包含当前服务器在线数、本期各类已投递和仅日报事件次数，以及开启相关提醒时最近同步的证书站点统计。只统计通知事件，不是全部登录日志。仅日报策略要求启用日报。开启域名提醒还需在 DNS 端单独允许，见 [DNS 联动](CERTIFICATES.md)。
6. 保存前会按目标去重，每个话题发一条不含运维数据的静音测试消息。验证错误不会切换配置，投递失败不会回退至管理员私聊。测试和保存分别需要新动态码。修改路由会取消原待发运维通知并重置计数；更换机器人、管理员或群组后请重新设置路由。关闭路由恢复按原通知 Chat ID 发送，原始登录记录仍保留。

- **投递追踪**：在通知中心按渠道、类型、分机编号或结果查询，每页 20 条。最近 24 小时的成功率按各渠道实际尝试次数统计，包含重试、不含测试。旧记录没有尝试次数时显示「—」。重试计划为该次失败时的安排，并非实时队列状态。
- **实时队列**：展示各渠道待发、重试、合并和最长等待时间。按队列条目统计，不等于最终发出的消息条数。话题路由连续调度 5 次实时通知后，为已到期的合并通知留出一次机会；严重超时的批次可以更早获得机会。遇到 429 时整组暂停。
- **话题批次**：一次发送对应一个历史编号，可按涉及的分机查询。提前重试只调整原任务的到期时间，不重播历史消息；批次中任一成员已完成、取消、过期或已再次尝试时，整批不能提前调度。后续实际投递仍按当时同类事件合并，日报仅自动重试。
- **测试与重试**：可向主控预设的 Webhook、Bark、Email 目标发送独立测试消息，不改变启用状态。测试或提前重试均需新的动态码，并写入审计。仅仍在等待的最新失败任务可以提前调度；已取消、已完成、已过期或遇到 429 限流的记录不能提前重试。提前调度不代表成功送达，仍受队列顺序和渠道节流约束。
- **功能设置 → SSH 异常登录与免打扰**：各项默认关闭，仅对新收到的记录生效，不拦截 SSH。可标记保留期内同一分机首次出现的用户或 IP、root 密码登录、非常用时段登录，以及同分机同用户在登录时间前 10 分钟内（含本次）出现至少 3 个不同的非可信 IP。每行一个可信 IPv4、IPv6 或使用网络地址的 CIDR，最多 32 行、1536 字节；仅豁免 IP 相关规则。
- **分组与分机策略**：最多 64 项，按全局 → 当前分组 → 分机逐项覆盖。可信地址整份替换，不与上级列表合并；留空可清除继承的地址。分组变更仅影响新收到的事件。
- **风险等级**：可开启同一 IP 跨分机登录检测，按当前分机的可信地址判断，在本次登录发生前 10 分钟内查找已入库的其他分机记录。共享出口可按需列入可信网段。跨分机、短时多来源和 root 密码登录为高风险；首次 IP 或用户为中风险；非常用时段为低风险。取最高等级，历史未分级的异常不重算。
- **免打扰及合并**：非常用时段以登录发生时间判定，免打扰以 Hub 接收时间判定。均用北京时间整点，可跨午夜，包含起点、不含终点，两端相同表示关闭。免打扰时收到的普通登录只记录、不补发。合并窗口为 0–60 分钟，0 关闭；开启时普通登录从首条起等待固定窗口，分机、用户、IP、认证方式和投递目标相同才合发。命中异常的登录跳过免打扰和合并，但仍遵循全局及分机通知开关。所有登录保留独立明细。
- **通知中心**：可直接测试、绑定、更换、暂停或恢复 Telegram。请先向机器人发送 `/start`。首次绑定需填写 Bot Token，修改管理员 ID 或通知 Chat ID 时由主控沿用已保存的 Token，不回显。仅在替换密钥时点「更换 Token」，留空或取消更换仍沿用原值。保存和恢复会先验证机器人、Webhook 状态和实际投递；任一检查失败不切换配置。测试、改密、调保留期、备份和恢复均要求新的 6 位动态码。每个动态码只能用一次。切换或停用机器人会取消原目标的待发送通知，不删除登录记录。轮询与投递结果用于显示网络、Token、目标、限流和轮询冲突状态。
- **分机管理 → 分组与通知**：可自定义分组，逐机开启登录、离线与恢复通知。全局与单机开关必须同时开启。关掉规则将取消相应的待投递消息，不会停止登录记录。旧版分机未上报版本时显示「版本未知」，升级后下一次心跳自动更新。
- **分机管理 → 批量设置**：支持跨页选择，最多 100 台。可统一修改分组、替换标签及调整登录、离线、恢复通知开关；未勾选的项不变。若有不可用分机，整批不生效。每台最多 10 个标签（每个最多 32 字节），可直接搜索标签。修改分组会影响按组授权的证书范围。
- **维护和离线历史**：单台和批量均可设置 1 分钟至 7 天的定时维护，或提前结束。维护会取消待发登录和上下线通知，不影响证书、心跳和登录记录；到期恢复原规则，维护期登录即使延迟上报也不会补发。详情显示最近 20 次离线，按最后心跳超过 180 秒判定；升级前已经结束的离线不追溯。恢复快照会还原标签及尚未到期的维护设置，不回滚离线历史。
- **分机管理 → 分机版本**：统计已配对的在线和离线分机。优先对比主控缓存版本，缓存不可用时参考 Hub 版本，两者都不代表线上最新版。可按版本、运行状态、组别及名称组合筛选，导出全部匹配的已配对分机 CSV。预发行版和无法识别的版本需要人工确认。分机版本更高时无需降级。
- **点击分机名称 → 运行详情**：查看最近登录、最近一次观察到的版本变化、分机本地队列、组件状态、证书摘要和升级步骤。命令仅供管理员复制到分机本地执行，主控不会执行远程命令。独立分机可用 `sudo lanqin-node update ssh --check` 检查，再运行 `sudo lanqin-node update ssh` 验签更新。原生 Hub 同机的 SSH Agent 随主控更新。
- **升级兼容**：建议先升级 Hub，再逐台升级 Agent。v1.12.0 Agent 保留原心跳正文，增加可选 `X-Agent-Health` 请求头。反代需原样传递该头和 `X-Agent-Version`。旧版或请求头缺失时仍能上报心跳，不把缺少数据视为组件故障。队列淘汰计数随本地队列持久化，只统计满队列挤出的事件，不含到期清理。离线分机显示最后一次数据。
- **检测范围**：Agent 仅检查标准路径下的 CLI、证书程序、Helper 和 Fail2ban 客户端文件，使用普通服务账户查询证书定时器、Helper 套接字和 Fail2ban 的 systemd 状态；查询超时或不支持时显示未知。不会收集站点内容、配置文件、命令输出或密钥。服务运行不等于网站证书验证成功或 SSH 防护规则生效。
- **运行概览 / 登录记录**：按北京时间查看 24 小时或近 7 个自然日的登录趋势。登录明细支持仅看异常、统计匹配用户数和 IP 数，并显示异常原因及合并至哪条记录。CSV 按已应用的筛选条件导出，最多 10,000 条。登录行中的投递状态专指 Telegram，合并行跟随首条记录；其他渠道在通知中心查看。
- **系统设置**：支持修改管理员密码并注销全部会话、手动查询 GitHub Releases、查看最近 100 条审计事件。登录与投递记录可保留 7 / 30 / 90 / 180 天，缩短期限会立即清理。分机离线补报期限、Telegram 重试队列和访客记录仍最多 30 天。修改后的密码摘要与机器人配置存入私有 SQLite；原安装文件仍为只读。重新绑定管理员或更改基础主控配置会分别使对应的 Web 覆盖失效。
- **本机快照**：数据库同级的 `snapshots/` 目录保存完整 SQLite 快照，不含外置 JSON。面板显示总大小和剩余名额，最多 20 份，最后一份预留给恢复前的回滚备份。满额时先归档旧快照，再输入新动态码、确认删除指定快照。删除不可撤销，操作会记入审计。快照可能包含凭据，切勿暴露给网站，请定期离线加密归档。
- **数据库与慢操作**：磁盘 WAL 库使用两个只读连接查询概览、登录记录及离线历史，写入和连接级临时表继续使用主连接。只读连接初始化失败时自动回退。自动快照在独立连接上制作和校验；手动快照与恢复仍会占用主连接。每小时分批清理过期登录及投递历史，每张表每批最多 512 条。Hub 日志中的 `SQLite 慢操作` 表示等待和执行合计达到 250 ms，`wait` 包含连接与工作线程排队时间，`run` 为执行耗时。
- **定时备份**：在「系统设置 → 自动备份」输入新动态码保存计划。默认关闭，可选每 6、12、24 或 168 小时，保留最近 1–14 份自动快照。首次备份在保存计划一个周期后执行；Hub 每分钟检查，停机错过多次只补一次，失败一小时后重试。先创建并校验新副本，再轮换本计划登记的旧副本，不清理手动和回滚快照。关闭计划不删除文件，在线恢复不回滚计划。请为临时副本留出空间，本机快照不替代异地备份。
- **本机诊断**：分机执行 `sudo lanqin-node doctor` 检查运行状态、队列、证书和本地签名包。执行 `sudo lanqin-node doctor --json` 只输出脱敏 JSON，可供人工核对后分享。发现异常时返回非零；程序不自动发送报告、修改配置或调用同步。
- **在线恢复**：先检查快照完整性、分机集合、配对及撤销状态；预检查失败不占名额。通过后自动备份，恢复名称、分组、规则和保留期，合并历史登录、清空待发队列并注销会话；不回滚账号、机器人、访客限制或分机凭据。**恢复会解除 LanQin-DNS 应用授权，清空证书摘要和配对申请，需重新关联。** 灾难恢复请停服还原同一时间的完整数据目录与外置配置，不要混用不同时间点的 SQLite/WAL 文件。

### 可选的扩展通知渠道

即使没有 Telegram，也可独立投递 Webhook、Bark 或邮件。只在主控创建 `/etc/ssh-tg/channels.json`（Docker 宿主机为 `runtime/config/channels.json`）。仅填写需要的字段，地址须为受信任的 HTTPS 端点。限制为 root 和主控服务组可读，Docker 组 ID 为 10001。重启主控后，在 **功能设置 → 扩展渠道** 勾选并保存。登录通知会发送服务器名、用户、来源 IP、认证方式和时间。

```json
{
  "webhook": "https://notify.example.org/events",
  "bark": "https://bark.example.org/DEVICE_KEY",
  "resend_key": "",
  "email_from": "alerts@example.org",
  "email_to": "admin@example.org"
}
```

Webhook 使用 JSON POST（`title`、`text`、`event`、`timestamp`），Bark 使用设备地址及 `title`、`body`，邮件使用 Resend API，需要 API Key 和已验证发件域。地址和密钥不会回传到浏览器。渠道独立排队和重试；停用或移除目标会取消该渠道的待发消息。更换目标前请先在面板关闭对应渠道，再改文件并重启。

### 访客管理和功能设置

**访客管理**按 Telegram 数字 UID 精确查询，支持正常、禁言中、已拉黑三种状态筛选和分页。列表只显示近 30 天有转发记录、已通过且验证仍有效或当前受限的访客。最近活动取最近转发或有效验证时间；转发数按近 30 天的已送达消息映射统计，不保存私聊正文。可直接按 UID 拉黑，或在行菜单中设置禁言、拉黑和解除限制。

**功能设置**由总控保存在 SQLite 中，点「保存设置」后生效，不需要重启。自动刷新或切换页面不会覆盖未保存的设置。

| 设置 | 初始值 | 作用 |
| --- | --- | --- |
| 访客私聊 | 开 | 关闭后不再接收新访客消息，并使待验证挑战失效；管理员仍能回复未受限的历史会话 |
| 允许媒体消息 | 开 | 关闭后只接收文字，不限制管理员回复 |
| 内容保护 | 关 | 对新转发和回复请求 Telegram 限制转发、保存；不能防止外部拍摄 |
| 欢迎语 | 系统默认 | 0–500 字符，显示于首次验证引导和 `/start`、`/help`；留空恢复默认 |
| 验证有效期 | 24 小时 | 1 小时、24 小时、7 天，仅作用于新通过的验证 |
| 每分钟消息上限 | 10 条 | 1–60 条，按访客分别计数，超限提示一次 |
| 重复消息过滤 | 30 秒 | 0–300 秒，0 关闭。每位访客分别过滤相同文字或相同媒体与说明；指纹仅短暂保存在内存，服务重启后清空 |
| 分机上下线提醒 | 开 | 使用 SSH 通知的目标聊天。停用时清除未投递状态提醒，重新启用不补发停用期间的状态变化 |

### 分机离线与恢复

收到首次心跳后开始监测，最后心跳距今**超过 180 秒**才判为离线。总控每 15 秒检查一次，启动时先给分机 60 秒补发心跳。每次故障只生成一次离线事件，收到新心跳时生成一次恢复事件；首次上线、未配对和已撤销分机不发提醒。持续时间按上次心跳计算，时间为 UTC+8。告警状态和待发队列会跨重启保留；同一分机先发离线、再发恢复。检测到的是心跳中断，不能据此断定服务器已关机。

概览显示待发登录与上下线提醒的合计，点击后查看待发登录明细；终端 `status` 分别列出两种数量。Telegram 接收成功但本地尚未写入确认时发生中断，有小概率重复投递。

### 可选功能故障隔离

面板及独立访客验证配置损坏时，相关入口会关闭，避免绕过身份验证。总控继续接收登录事件并尝试推送提醒。私聊轮询、消息投递、状态监测、数据清理任务出错时按任务重启；慢速私聊请求不会占用登录投递队列。主配置、核心数据库、监听端口及外网仍是必要依赖。若管理页不可用，请先查看 Hub 服务日志；修复配置后重启 Hub 即可。

### 重置、备份与排查

- 忘记密码、丢失验证器或轮换 Turnstile 密钥时，在总控再次运行 `sudo bash install.sh --setup-admin`。这会重新设置全部面板凭据，需重新扫码绑定。验证通过后脚本备份旧配置并重启 Hub，原会话失效。`--hub --reconfigure` 修改的是总控配置，不重置面板凭据。
- 面板配置 `/etc/ssh-tg/admin.json` 权限为 `0640`，只供 root 与 Hub 服务组读取。它包含 Argon2id 密码摘要、TOTP 密钥及 Turnstile 密钥。将其与总控配置和一致的 SQLite 快照一起加密备份；脚本备份保存在 `/var/backups/ssh-tg/`，也要限制访问。不要把这些文件上传到代码仓库或分机。
- 未启用面板时，`/` 和 `/ui-api/…` 返回 404 是正常现象。启用后遇到 403，请检查 `public_url`、原始 Host/Origin、Turnstile 允许域名和密钥；401 时检查密码、手机与总控时钟，使用新的动态码；429 时稍后再试。页面空白时检查 CDN 缓存、脚本改写及 CSP。撤下公网面板时，移除反代中的面板段并重载，保留分机接口和健康检查。

## 4. 本地管理

在总控终端执行；默认数据库与配置权限不允许普通用户访问。如果 sudo 提示找不到命令（部分 CentOS/RHEL 的 secure_path 不包含 /usr/local/bin），请像上面的安装示例一样使用完整路径。

```bash
sudo ssh-tg-hub status
sudo ssh-tg-hub node add 日本-01
sudo ssh-tg-hub node list
sudo ssh-tg-hub node info 2
sudo ssh-tg-hub node pair 2               # 为尚未配对的分机重新发码，旧码立即失效
sudo ssh-tg-hub node rename 2 日本-02
sudo ssh-tg-hub node revoke 2             # 立即撤销该分机，不删除历史
sudo ssh-tg-hub logs                       # 默认最近 100 条
sudo ssh-tg-hub logs --node 1 --user root --days 7 --ip 203.0.113.10 --limit 50
sudo ssh-tg-hub check                      # 实际发送测试消息
sudo journalctl -u ssh-tg-hub -n 50 --no-pager
sudo journalctl -u ssh-tg-agent -n 50 --no-pager
```

- 心跳间隔 60 秒，最后一次心跳超过 180 秒标记为离线。分机名称以总控登记为准，主机名和操作系统由分机识别。撤销后应停止对应 Agent；如要重新接入，使用新的分机名和 `--agent --reconfigure`。配对成功但本机凭证丢失时亦如此。
- 每条认证记录包含服务器、用户、来源 IP/端口、认证方式与事件发生时的服务器时区。密码、密钥、指纹和完整原始日志不会上报。SCP、SFTP 等新认证也会触发。
- 持久化队列最多 1,000 条，满时记录告警并淘汰最旧项；恢复联网后按顺序补报。Hub 按分机与事件 ID 去重，事务提交后才确认。SSH 提醒优先于新访客转发，失败重试并遵循 Telegram 限流。Telegram 接收成功而本机在记录成功前异常退出可能造成重复投递，不承诺跨服务严格一次。
- 登录明细、未投递事件和回复映射默认保留 30 天；Hub 启动和每小时清理。过期事件不再补发。升级备份是单独的敏感快照，请按自己的留存制度管理。时间比总控快 5 分钟以上时应先校准分机时钟。

## 5. 双向私聊和防刷

访客首次私聊或发送 `/start` 时会收到「开始人机验证」按钮。在 **Telegram 客户端内**完成 Cloudflare Turnstile 后，机器人会将本次验证提示改为「验证已通过」，显示有效期并移除按钮。有效期内重新打开验证页只显示现有结果，不会延长有效期。可用 `/start` 或 `/help` 查看当前操作说明。

**验证通过不等于消息已送出**。返回原对话后请重新发送问题。验证前的内容不会保存或补发。每次新验证后，首次成功转发且已建立回复关联时，机器人会提示「消息已转交管理员」；这不表示管理员已经阅读。验证页不索要密码、Telegram 登录码或管理员 2FA。

- **已配置面板**：升级后自动复用面板的 Turnstile 站点，无需再创建一个。总控分别核对管理登录的 `login` 和私聊的 `tg_chat` 动作。使用已允许此总控主机名的正式密钥。
- **仅使用 CLI 或需要单独的访客密钥**：在总控新版安装目录执行 `sudo bash install.sh --setup-visitor`，只需输入 Site Key 和 Secret Key。独立配置 `/etc/ssh-tg/visitor.json` 优先于面板密钥，不会开启管理面板。密钥如需轮换，请再次运行同一命令。请保护该文件和安装备份。
- **验证条件**：Telegram Mini App 启动签名、签发时间、账号与机器人对应关系，以及 Cloudflare 的成功标志、hostname、action 与本次挑战的 cData 均由服务端检查。只打开页面或传访客 ID 无效。5 分钟内完成验证，过期后返回机器人发送 `/start` 重试。每次挑战最多提交 5 次。没有密钥、验签失败或 Cloudflare 故障时不会放行新访客。
- **频率限制**：通过后该账号在当前机器人与管理员范围内默认 24 小时有效，重启保留；每个 60 秒窗口默认最多 10 条访客消息，超限提示一次。重复消息和被拒的媒体也计入上限，同一 Telegram 更新重试不会重复扣除。未验证时同一账号每分钟最多收到一次提示，所有账号合计每分钟最多 30 次验证提示。管理员回复和 SSH 通知不参与上述验证。
- **升级验收**：检查总控域名 `/?verify` 可在 Telegram WebView 打开。反代需允许根路径的 GET、POST 并透传查询参数，不能额外加全站 X-Frame-Options: DENY。用非管理员账号给机器人发消息，验证前确认管理员未收到，验证后重发并测试管理员回复。无需更新远端分机。

管理员收到的文字或媒体默认显示访客昵称、公开的 `@用户名` 和数字 ID。点击昵称可尝试打开 Telegram 个人资料（受客户端和隐私设置限制）。**功能设置 → 访客消息显示** 可调整各字段、回复提示和连续消息间隔。默认 5 分钟内同一访客连续发言时精简身份行，切换访客或超时后恢复完整信息。只改变展示，不合并消息。长按或右键任意一条，选择 **回复**，机器人使用 `copyMessage` 转给原访客，不附加管理员账号。支持文字、图片、音频、语音、视频、文件和 GIF。附加访客标签后超过 Telegram 长度限制时会提示分段发送。

**折叠按钮（默认）**：新访客消息下只显示「管理访客」。点开可查看信息、拉黑、解除限制或禁言 1 小时、24 小时、7 天；执行限制后自动收起。同一访客下一条消息投递成功后，机器人会尝试移除上一条的按钮。老版本已经发出的键盘不会批量清理，Telegram 拒绝编辑时旧按钮可能保留。回复任一有效访客消息发送 `/manage` 可在该访客最新消息上展开原生菜单。

**点击 TGID 打开管理窗口（可选）**：

1. 在 [@BotFather](https://t.me/BotFather) 发送 `/newapp`，选择主控正在使用的机器人。按提示创建带 Short Name 的 Mini App。Web App URL 填 `https://你的主控域名/?manage`，不要替换访客验证用的 `/?verify`。反代根路径须保留查询串、Host 和 Origin，支持 GET、POST。
2. 在「功能设置 → 访客消息显示」打开 Mini App，把 BotFather 注册的 Short Name（例如 `visitors`，不是完整网址）填入并保存。机器人用户名尚未获取时仍采用折叠按钮。如果短名称配置错误或客户端无法打开，可回复 `/manage` 备用。
3. 让访客发一条新消息。管理员点击带链接的 TGID，或精简行中的「管理」，Telegram 会尝试以紧凑窗口打开访客资料。可复制 ID、查看近 30 天记录、写备注与标签、自定义禁言（1 分钟至 30 天）、拉黑、解除限制或要求重新验证。窗口打开后 5 分钟内有效，过期请从聊天重新打开。

管理页核对 Telegram 签名、时间、管理员身份和签名内的启动参数，不使用面板 Cookie，也不接受浏览器指定访客 ID。转发链接不会授予他人管理权限。限制期间双向转发都停止；禁言到期自动解除，拉黑持续到手动解除。解除限制后访客需重新验证。关闭 Mini App 或更换短名称会使已发出的管理链接失效。

私聊支持 `/start`、`/help`、`/id` 和管理员专用的 `/manage`；不处理群聊、其他机器人消息或服务器管理指令。未引用消息、误回 SSH 提醒、回复映射已过期均不会转给访客。不保存私聊正文、Telegram 签名启动数据或 Turnstile 答案。启用 Mini App 时，主控保存最近一次转发的昵称、公开用户名、随机管理入口及管理员填写的备注和标签。访客卡片随最后一条回复映射过期清理，限制历史保留 30 天。更换机器人或管理员后不复用旧映射和验证状态。

## 6. 升级、迁移与卸载

```bash
sudo bash install.sh --update             # 从 GitHub 更新当前角色，保留配置
sudo env SSH_TG_RELEASE_DIR="$PWD" bash install.sh --update   # 从本地发行目录更新
sudo bash install.sh --hub --reconfigure  # 重新输入总控配置；已登记名称用 node rename 修改
sudo bash install.sh --agent --reconfigure # 重新配对独立分机，旧队列先备份
sudo bash install.sh --uninstall          # 移除 Rust 程序和服务，保留数据、配置和账户
```

安装前校验 SHA-256，切换时备份到 `/var/backups/ssh-tg/`，失败时尝试恢复原程序、单元文件、数据库和原服务状态。备份目录仅限 root。服务配置位于 `/etc/ssh-tg/hub.json` 和 `/etc/ssh-tg/agent.json`，权限 `0640`，各自仅允许 root 和对应服务组读。状态目录 `/var/lib/ssh-tg-hub/` 与 `/var/lib/ssh-tg-agent/` 权限 `0700`。

从旧版 Python 迁移时，在原总控运行 `--hub`。根据提示留空复用 `/etc/ssh-tg-notify.json` 的已有字段，补充域名和缺少的管理员 ID。安装器停用旧监听器、替换旧总控服务，按 Bot 数字 ID 与管理员 ID 导入 `relay-*.sqlite3` 中的回复映射和更新进度，再启动 Rust 服务。其他机器逐台改用 `--agent`。旧配置保留用于回退，**所有分机迁完后请在 BotFather 轮换旧 Token，只在总控重新配置新 Token**，并妥善处理各机上的旧文件。请勿同时启动旧版和新版。

## 7. 构建与发布

源码使用 Rust stable、Cargo Workspace 和 Vue 3。仅构建机需要 Node.js（建议 22.12+ 或 24）和 npm，目标服务器不需要。先构建前端，让 Rust 可以嵌入 `web/dist/index.html`，再执行工作区检查、测试与编译。在 Ubuntu 构建机的项目根目录执行：

```bash
sudo apt-get install -y musl-tools nginx-light
arch=$(uname -m) # x86_64 或 aarch64，以下命令使用对应架构的原生构建机
rustup target add "$arch-unknown-linux-musl"
npm ci --prefix web && npm run build --prefix web
npm test --prefix web
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 -B tests/test_hardening.py
python3 -B tests/test_cert_upgrade.py
python3 -B tests/test_image.py
python3 -B tests/test_nginx.py    # 仅在隔离构建机执行，需空闲回环端口 8787、18787
CC_aarch64_unknown_linux_musl=musl-gcc cargo build --workspace --release --locked --target "$arch-unknown-linux-musl"
GITHUB_REPOSITORY=OWNER/REPO bash deploy/package.sh
bash deploy/package-docker.sh    # 构建机 Python 3.11+，生成主控容器离线包
```

原生子包位于 `dist/rust/`，完整的原生与 Docker 安装包位于 `dist/`。两个打包脚本均接受架构参数，交叉构建时用 `LANQIN_PACKAGE_DIR` 分隔输出目录，避免不同架构共用中间文件。Release 工作流按架构编译和测试，签名任务分别签署两个分机包，再合并分发清单，正式 Hub 镜像含两种架构的分机签名包。不要提交真实配置。

### GitHub 容器镜像（GHCR）

- **正式发布**：推送与 `Cargo.toml` 一致的标签（例如 `git tag v1.20.0 && git push origin v1.20.0`）。[Release 工作流](.github/workflows/release.yml) 调用 [镜像工作流](.github/workflows/docker.yml)，复用两种架构的离线镜像，创建多架构清单。发布 `ghcr.io/lanqin996/ssh-tg-notify:1.20.0`、`:v1.20.0` 和 `:sha-<12 位提交号>`；只有正式版更新 `:latest`，预发布版不更新。镜像推送成功后发布 Release。统一分机包必须在独立环境签名，不能用 SHA256SUMS 代替签名。
- **构建触发**：普通分支推送不构建。推送 `v*` 标签只构建一次，PR 和手动运行 **Rust CI and release** 仅验证及打包，不发布。
- **手动预览**：在 GitHub 的 **Actions → Publish Hub image to GHCR → Run workflow** 选择分支。使用 `Dockerfile` 构建 `linux/amd64`，只发布 `:preview-<12 位提交号>`，默认分支还会更新 `:edge`。不创建 Release，不覆盖正式版。
- **权限与拉取**：工作流使用内置 `GITHUB_TOKEN`，需要允许 `packages: write`，不需要配置 Docker Hub 密钥。包名为小写的 GitHub 仓库路径。首次发布后如需匿名拉取，在 GitHub Packages 中将该包设为 Public。实际拉取命令见工作流运行摘要和 [GHCR 部署说明](DOCKER.md#从-ghcr-拉取主控镜像)。分机不拉镜像。

**排查**：若收到了测试消息却没有登录提醒，先检查 `sudo journalctl -n 30 --no-pager _UID=0 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth`。若日志存在，再查看分机与总控服务日志。HTTP 401 通常说明配对码无效或凭证已撤销，409 表示 Telegram 长轮询冲突。服务不要求也不建议关闭 TLS 校验。
