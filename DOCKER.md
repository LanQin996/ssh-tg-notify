# 主控 Docker 部署 · 分机继续一键安装

只在一台 **Linux x86_64 主控** 上安装 Docker Engine 和 Docker Compose v2（建议 2.20 或更新版本）。分机继续用原来的 Bash 命令安装原生 Rust Agent，由 systemd 启动，**不需要 Docker**。容器中不运行 Agent、sshd、systemd、Fail2ban 或单独的数据库。

## 新装主控

准备好专用 HTTPS 域名、Telegram Bot Token、管理员数字 ID。先用管理员账号私聊机器人发 `/start`。使用面板或访客私聊还需 Cloudflare Turnstile 正式站点密钥，使用面板时还需 TOTP 身份验证器。

将 `ssh-tg-notify-docker-x86_64.tar.gz` 上传到主控。在不对外提供静态文件的固定目录解压并执行：

```bash
tar -xzf ssh-tg-notify-docker-x86_64.tar.gz
cd ssh-tg-docker
sudo bash docker-hub.sh
```

如果同一主机上已有旧版 systemd 总控，**不要执行新装**，改用下方迁移命令。

脚本校验发布包，使用 `docker load` 导入包内镜像，无需从 Docker Hub 拉取镜像或安装 Node.js、Python、Rust。首次运行在无网络、不记录日志的临时容器中提示输入域名、Token、管理员 ID、通知 Chat ID（默认管理员）与名称。选择：

| 输入 | 服务 |
| --- | --- |
| 1（默认） | 管理面板 + 访客双向私聊 + SSH 通知。设置密码、Turnstile 和 2FA，扫描终端二维码后输入动态码。 |
| 2 | 只启用经过 Turnstile 验证的私聊与 SSH 通知，不开放管理面板。 |
| 3 | 仅 SSH 通知，不启用面板或访客转发。 |

向导会隐藏敏感输入。不要录屏或分享二维码。初始化不发送 Telegram 测试消息；启动完执行 `sudo bash docker-hub.sh --check` 才会实际检查 Webhook 和发出测试通知。离线镜像不等于离线运行：总控仍需访问 Telegram 和启用的 Cloudflare 服务。

## 从 GHCR 拉取主控镜像

也可以不下载离线包。使用与镜像**相同版本的仓库源码**，在包含 `compose.yaml`、`docker-hub.sh` 和 `Dockerfile` 的项目根目录执行。将 `owner/repo` 换成全小写的 GitHub 仓库路径。私有包需先执行 `sudo docker login ghcr.io`，使用有该包读取权限的账号。

```bash
image=ghcr.io/owner/repo:1.5.0
sudo docker pull "$image" &&
  sudo docker tag "$image" "$(sudo docker compose config --images)" &&
  sudo bash docker-hub.sh
```

本地标签供默认禁止自动拉取的 Compose 使用，不会重新构建镜像。初始化、反向代理和分机操作与离线包相同。已有原生主控时将最后一行改为 `sudo bash docker-hub.sh --migrate-systemd`；已用源码目录部署的 Docker 主控更新时，在原目录同步新版部署文件，保留 `runtime/`，拉取并标记对应版本后执行 `sudo bash docker-hub.sh --update`。不要混用带离线镜像的解压目录，脚本会优先校验和加载包内镜像。

## 域名和分机

容器内使用 `run --container` 监听 `0.0.0.0:8787`，Compose **只发布到宿主机的 `127.0.0.1:8787`**。不要将 8787 直接发布到公网。使用宿主机上的 [Nginx](deploy/nginx.conf) 或 [Caddy](deploy/Caddyfile) 示例，将专用 HTTPS 域名转发到 `http://127.0.0.1:8787`，保留原 Host、Origin 和查询参数。若反代本身也在容器里，需另外接入主控所在 Docker 网络并用 `http://hub:8787`，容器内的 127.0.0.1 指向反代自身。不要对分机 API 启用浏览器挑战或缓存。

```bash
curl -fsS https://notify.example.com/health    # 替换为自己的域名，预期 {"ok":true}
sudo bash docker-hub.sh --check
```

在主控面板选择 **分机管理 → 添加分机 → 生成安装命令 → 复制安装命令**。如果未启用面板，可在主控的 `ssh-tg-docker/` 目录执行：

```bash
sudo docker compose exec -T hub ssh-tg-hub node add 香港-01
```

只把最后一行粘贴到目标服务器终端执行，10 分钟内有效且只能用一次。Agent 从主控 HTTPS 下载、校验、配对和注册原生服务；无需访问镜像仓库、上传分机压缩包或填写 Bot Token。默认尝试启用 SSH Fail2ban，取消面板勾选或在 `node add` 后加 `--no-hardening` 可跳过。保持当前连接，新开一条 SSH 连接验证提醒。

**主控宿主机自身的 SSH**：新装容器没有宿主机日志、Docker 套接字或防火墙权限，因此不会自动监控宿主机。若需要，同样新建一台分机，在宿主机终端运行那一行（不是在容器内）；需确保宿主机可访问总控 HTTPS 域名。已有本机 Agent 迁移后无需重复操作。

## 从原生 systemd 主控迁移

在原主控同一台机器上解压 Docker 整合包，进入 `ssh-tg-docker/`，确保没有其他同名 Compose 项目和未归档的容器数据：

```bash
sudo bash docker-hub.sh --migrate-systemd
```

脚本先验证镜像与配置，随后停止并禁用旧的 `ssh-tg-hub.service`，复制主控配置与停写后的 SQLite 数据库（含可能存在的 WAL/SHM），再启动容器。原配置、原数据库、本机 Agent 和 Fail2ban 均保留，不把分机凭据复制进容器。域名与上游端口保持不变时，其他分机无需更新或重新配对。若启动失败，脚本尝试恢复原服务状态。**不要同时运行两个 Hub**，迁移成功后使用容器内 CLI，不要在旧主控目录继续运行 `install.sh --update` 或启动旧服务。

## 持久化与运维

在同一部署目录内操作。长期容器以 UID/GID 10001 运行，根文件系统只读，删除所有 Linux capabilities，启用 no-new-privileges；仅挂载本项目的两个专用目录，配置目录只读。请使用本地标准 Docker Engine 和支持 Unix 权限的文件系统；脚本不负责远程 Docker context、rootless UID 映射或 NFS 权限配置。

| 宿主机路径 | 内容 |
| --- | --- |
| `runtime/config/` | `hub.json`、可选 `admin.json` 和 `visitor.json`。由脚本设置所有者及权限，禁止提交或通过 Web 暴露。 |
| `runtime/data/` | SQLite 数据库、分机、配对、登录、提醒队列、访客限制和设置。 |
| `runtime/backups/` | 更新前的敏感快照，限制 root 访问；请按留存策略定期加密归档。 |

```bash
sudo bash docker-hub.sh --status          # 容器及分机状态
sudo bash docker-hub.sh --logs            # 跟随总控日志
sudo bash docker-hub.sh --setup-admin     # 新开或重置面板密码、2FA 和 Turnstile
sudo bash docker-hub.sh --setup-visitor   # 单独设置访客 Turnstile
sudo bash docker-hub.sh --reconfigure     # 修改域名和机器人配置
sudo docker compose exec -T hub ssh-tg-hub node list
sudo docker compose exec -T hub ssh-tg-hub logs --days 7
sudo bash docker-hub.sh --stop            # 停止并移除容器，保留 runtime/
sudo bash docker-hub.sh --start           # 复用配置启动
```

更新时将新版 Docker 包解压到原目录，保留 `runtime/`，然后运行 `sudo bash docker-hub.sh --update`。脚本会备份配置和数据库、导入新镜像并等待健康检查。也可在完成初始化后使用 `sudo docker compose up -d` 和 `sudo docker compose ps`。Compose 不从注册表自动拉取；不可只拷贝 compose.yaml 而不加载镜像。镜像不含命令行 shell，使用 `docker compose exec -T hub ssh-tg-hub …` 直接执行管理命令即可。

如需备份，先停容器再复制整个 `runtime/config/` 与 `runtime/data/` 至安全位置。不要只拷贝运行中的单个 SQLite 文件。恢复时在容器停止状态下还原同一快照的两个目录，再运行 `sudo bash docker-hub.sh --start`。

## 可选：从源码构建

源码包提供 `Dockerfile` 和 `.dockerignore`。在 Linux amd64 构建机项目根目录运行以下命令，使用多阶段构建自动编译 Vue、Hub 和给分机下载的 Agent，运行容器仍只有 Hub；构建需要访问基础镜像及依赖源。

```bash
sudo docker build --platform linux/amd64 -t ssh-tg-hub:1.5.0 .
sudo bash docker-hub.sh
```

如果选择通过 Rust 原生构建链生成离线镜像，请在 [README.md](README.md) 的发行构建完成后执行 `bash deploy/package-docker.sh`。镜像生成器使用 Python 3.11+ 标准库，只在构建机运行。
