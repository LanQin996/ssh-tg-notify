# LanQin 证书分机：发布、安装与恢复

SSH Agent、证书 Agent 各自配对并使用不同账户。证书 Agent 通过 systemd Timer 运行，不开网络监听端口；本机 Helper 由 Unix Socket 按需启动，核对调用身份及本地授权。证书站点私钥不上传。DNS 主控的设置见 [节点托管部署](https://github.com/LanQin996/LanQin-Dns/blob/main/docs/node-deployment.md)。

## 1. 独立签名发行

在可信 Linux 构建环境从审核过的版本生成安装包，准备 Node、Rust、musl、GNU tar 和 gzip：

```bash
set -euo pipefail
npm ci --prefix web
npm run build --prefix web
arch=$(uname -m) # x86_64 或 aarch64
rustup target add "$arch-unknown-linux-musl"
CC_aarch64_unknown_linux_musl=musl-gcc cargo build --locked --release --workspace --target "$arch-unknown-linux-musl"
bash deploy/package.sh
```

将 `dist/rust/lanqin-node-linux-<架构>.tar.gz` 交给与两个主控隔离的发布方。两个架构分别签名，下例以 x86_64 为例，ARM64 使用 aarch64。仅打包或发布 SHA256SUMS 不代表已签名。核对构建来源、版本和包内容后，在独立签名机使用发布方已有的签名密钥（支持 OpenSSL SHA-256 签名，例如 RSA）生成同名 `.sig` 文件。下列变量指向受保护的发布密钥，不是站点 TLS 密钥：

```bash
set -euo pipefail
pkg=lanqin-node-linux-x86_64.tar.gz
openssl dgst -sha256 -sign "$RELEASE_SIGNING_KEY" -out "$pkg.sig" "$pkg"
```

只分发归档和分离签名，勿将发布私钥放到 Hub、DNS、分机或构建产物。通过独立可信渠道向分机预置 `/etc/lanqin-release.pem` 公钥，核对指纹，确保为 root 拥有的常规文件，不允许其他用户修改。版本选择由本机管理员核对，签名本身不能阻止回放旧的已签名包。

### 受保护的自动签名（正式发布必需）

使用 GitHub Actions 时，先保护发布标签、限制签名环境只能从授权正式标签运行，建议为 `node-release` 环境设置独立审批人。在该环境设置秘密 `LANQIN_NODE_RELEASE_KEY`（专用 PEM 签名密钥，仅签名任务可见），设置变量 `LANQIN_NODE_RELEASE_PUB` 为相应 PEM 公钥，最后开启仓库变量 `LANQIN_SIGN_NODE=true`。签名任务使用独立 runner，不检出源码，不执行构建产物；未配置、签名或核验失败时不发布。只编译一次，后续复用原归档。不要将私钥写入仓库、普通变量、主控或分机。

### 国内下载与镜像加速

镜像目录共用一个 `lanqin-node-version.txt`，每种架构提供 `lanqin-node-linux-<架构>.tar.gz` 和同名 `.sig`，架构为 `x86_64` 或 `aarch64`。所有压缩包内版本必须与版本文件一致。正式镜像内置两套签名包；原生 Hub 或自建镜像可将这些文件放入 `/usr/local/share/lanqin-node/`（容器可只读映射）后重启。请同步 Nginx / Caddy 的下载白名单和引导文件。面板显示的缓存版本仅表示至少有一套完整包；固定来源必须包含分机所需架构。分机独立验签并核对架构。

**首次安装**：在已更新引导的 HTTPS 面板选择「复制验签安装命令」，在 Linux x86_64 或 ARM64 的交互式 Bash 终端执行。需要 systemd、curl、OpenSSL、GNU tar、coreutils 和 sudo 或 root，不要求预装 CLI 或公钥。更新反代规则，额外允许 `GET /api/v1/node-files/lanqin-bootstrap.sh`，固定 CDN 时也要同步该文件。引导摘要与版本绑定，升级主控时同步更新。旧版仅 SSH 下载命令不属于此流程。

命令默认包含当前面板 10 分钟单次配对码，可能留在剪贴板或历史记录中。可关闭自动配对并在本机单独输入。安装器通过标准输入传递配对码，不向下载源发送。已授权的 SSH 分机可一键配对 DNS；已有身份默认保留。使用 DNS 面板提供的带码命令时，已有证书身份需要明确确认后才会使用新授权，无需重新手填。证书站点由管理员在本机确认，可批量选择。

首装先核对命令来源和引导摘要，后检查引导内的公钥、包签名及版本。已有不同公钥时停止，不静默换钥。若主控不可信，不要执行其提供的任何命令；请在独立可信环境核验下列指纹并使用离线安装。更换签名密钥时需同步更新两端引导和指纹。

- v1.14.2 引导 SHA-256：`b9165ea188ff89660e19eefa958676af1d76fab3c6cfc4920139d897eeb1b6e1`
- 发行公钥 SHA-256（DER SPKI）：`725b882cb66814f0973e0a89e86dd5700f427eb7bfb60a7bc09daf5c87e55342`

自动和优先级模式仅在常规源全部失败时访问 `https://ghfast.top/https://github.com/…`，不会把第三方镜像参与正常竞速。固定源模式不回退。`source test` 主动检查所有来源，包括 ghfast；单次 `update --source ghfast` 可直接指定。镜像不接收分机身份或主控凭据，不能跳过验签。

```bash
sudo lanqin-node install cert --hub https://dns.example.com --mirror https://cdn.example.com/lanqin --source auto
# 仅 SSH 用 install ssh；两种组件一起用 install all
sudo lanqin-node source list
sudo lanqin-node source add hub https://notify.example.com
sudo lanqin-node source add cdn https://cdn.example.com/lanqin
sudo lanqin-node source test
sudo lanqin-node source set hub
sudo lanqin-node source priority
sudo lanqin-node source auto
sudo lanqin-node update --check
sudo lanqin-node update --source hub
sudo lanqin-node source remove cdn
```

配置由分机管理员保存在 `/etc/lanqin-sources.json`。最多 8 个自定义源，`github` 是内置官方来源，`hub` 使用主控根地址，其他源指定完整目录。测速仅请求版本文件。自动模式并发探测，先比较版本，同版本选延迟低的；优先级模式同版本按主控、自定义、官方排列。固定模式和单次 `--source hub` 仅访问选定源。安装及更新要求包、签名来自同一源；验签失败、包内外版本不一致或低于本机版本则拒绝，允许回退时自动尝试下一源。仅官方源允许受限的 GitHub HTTPS 跳转。不使用系统代理或配对凭据。`update --check` 也会下载完整包并验签，但不安装。未签名或不含版本清单的旧版不能作为在线源。

## 2. 本机验签和安装

需要 x86_64 或 ARM64 Linux、systemd、Bash、OpenSSL、GNU tar、util-linux、受信任的公网 HTTPS 来源及正确时钟。宝塔 Nginx 可接管已有证书，或在支持首签的主控下授权纯 HTTP 站点。先将归档与签名复制到全新、仅 root 可写的目录，用可信本机终端在该目录执行以下操作。**不能先运行从主控复制的脚本再依赖它自检。**

```bash
# 在 root 自有目录中的 root Bash 执行；每次升级也先完成这一步。
set -euo pipefail
umask 077
case $(uname -m) in x86_64) arch=x86_64 ;; aarch64|arm64) arch=aarch64 ;; *) exit 1 ;; esac
pkg=lanqin-node-linux-$arch.tar.gz
openssl dgst -sha256 -verify /etc/lanqin-release.pem -signature "$pkg.sig" "$pkg"
# 仅在 Verified OK 后，从刚刚验证的同一归档提取安装器。
tar -xzf "$pkg" --no-same-owner install.sh
bash ./install.sh --cert
```

切勿把未验签脚本交给 root。安装器会再次核对归档签名和脚本一致性；无公钥、签名缺失、签名错误或版本不符应停止。归档离线验签不需要网络；配对、同步、可选系统包安装仍需联网。旧版 SSH 一键命令信任 Hub 的安装脚本，不用于双平台安全接入。

| 已验签安装器参数 | 作用 |
| --- | --- |
| `--cert` | 仅安装证书模块，也用于已有 SSH 分机增装 |
| `--cli` | 仅增装或更新本地管理工具和验签缓存，不配对、不改变运行中的服务 |
| `--both` | 安装两个模块；已有 SSH 配置时保留原配对和队列 |
| `--signed-ssh` | 仅安装 SSH；新装可追加 `--no-hardening` 跳过 Fail2ban |
| `--signed-ssh-update` | 通过本地发行包升级独立 SSH 分机，不适用于同机原生 Hub |
| `--cert-sites` | 本地重新选择站点，替换整个授权清单，提交后同步 |
| `--cert-repair` | 优先从已授权的 SSH 分机发现 DNS，核对面板识别码后换绑。跨主控迁移后仍须在原主控撤销旧节点 |
| `--cert-update` | 从新验签包更新已安装的证书组件，不从主控拉取程序 |
| `--cert-uninstall` | 停用并移除证书程序和服务，保留证书、备份与身份数据 |

需要 SSH 时在 Hub「分机管理」获取单次码，新装可用 `--both --no-hardening`。证书码由 LanQin-DNS「服务器管理」另行生成，有效 10 分钟，按提示输入，不经命令行参数、聊天或日志传递。SSH 分机撤销与证书节点撤销相互独立。

### 哪些站点可以选

**HTTP 首签**：先更新 DNS 主控以支持 `first_issue`，再升级分机证书组件。仅支持宝塔 Nginx 中一个配置文件对应一个 server、单行公共 IPv4 `listen 80;` 和 1–25 个具体 DNS 域名。不限制网站根目录；反向代理的上游即使使用 HTTPS 也不等于网站已启用 HTTPS。目标证书目录不得已有证书或私钥。

宝塔反向代理在 `server` 前生成的 `proxy_cache_path` 无需删除。支持一条或多条独立成行、以分号结束的缓存声明，原缓存和代理配置保留不变。其他前置指令、多个 `server` 或不能明确判定边界的配置不会自动改写。

在本机通过 `sudo lanqin-node cert authorize` 核对清单，输入 `y` 批量确认，输入 `m` 逐项选择，回车取消。原配置备份保存在 `/var/lib/lanqin-helper/<站点 ID>/http-*.bak`。HTTP 首签先加入空的 `lanqin-https.inc` 并检查加载状态；预演不会开启 443。正式签发后先校验证书链与本机 SNI，失败尝试恢复 HTTP。撤销授权不关闭已部署的 HTTPS。

**宝塔 Docker 反向代理**：支持与站点同名的标准 Nginx 配置及 `/www/dk_project/sites/<站点>/<站点>.json`。首次授权时确认转换范围，默认保留已有 IPv6 设置；如果已配置指向本机的 AAAA，且系统支持 IPv6，可以在出现提示时选 `v` 全选并为新首签项目启用双栈 443。首签成功后独立的 `lanqin-cert-native.service` 按本机授权把临时引用切换为原生监听和证书路径，只更新项目的 SSL 和必要的 IPv6 开关。不修改反代目标、强制跳转或宝塔自动续签设置。其他非该模板的站点保留原有部署方式。

### 已授权站点的历史 HTTPS 迁移（1.20.1）

`cert preflight` 验证 Nginx 能否加载配置，不验证各站点是否满足续签授权。HTTPS 正常、预检通过，但 `cert list` 或 `cert check` 仍提示待迁移时，请区分：

- `legacy_https_migration`：当前仍使用经授权的 `lanqin-https.inc`，已部署证书且宝塔项目支持原生切换。可运行 `sudo lanqin-node cert auto`，核对站点、证书指纹及 IPv4/IPv6 监听后在本机确认。这里的迁移不需要新增授权、重新配对或签发。**auto 后续仍会触发一次正常同步**。
- `panel_ssl_drift` 或其他校验失败：宝塔开关、证书路径、HTTPS 引用、反代配置、授权指纹等可能发生了变化，不能仅凭文件名确定是旧配置。请核对 `cert list` 的具体原因；确需人工确认配置基线时用 `cert authorize`。首签占位文件、已排队的原生切换及不属于宝塔 Docker 反代的普通站点不作为历史配置迁移。

只处理迁移、不触发签发或同步时，可使用以下命令：

```bash
sudo lanqin-node cert migrate           # 只读预览
sudo lanqin-node cert migrate --apply   # 重新扫描并逐站处理符合条件的授权站点
sudo lanqin-node cert check
```

`--apply` 不接受任意路径、命令或新站点，不启停定时器，不自动认可新 SSL 模板。若要增加未在授权中确认的 IPv6 443 监听，改用交互式 `cert auto`。有未完成事务时先恢复；有在途订单、未通过校验或需人工确认的站点会跳过并返回非零。预览不保存计划，实际执行会重新扫描；同一批次内写入前再次核对授权、配置和本机 SNI 指纹。已成功切换的站点重复执行不会再次改写。

每站独立提交，切换前的配置备份在 `/var/lib/lanqin-helper/<站点 ID>/native-*.json`。通过隔离预检、写入、复检、重载和相应地址族的 SNI 指纹校验后才更新授权。切换失败时停止后续迁移，尝试回退当前站点，不撤销已成功的其他站点；如检测到外部并发改写则保留 `native-journal`，核对现场后执行 `cert authorize` 确认恢复。通过 `auto` 或 `migrate --apply` 执行的历史迁移在 `/var/lib/lanqin-helper/migration-audit.jsonl` 记录时间、站点 ID、计划摘要、入口和结果，不记录私钥或配置正文。

证书升级命令在提交程序更新后主动执行只读预览，不代替管理员批准改写。正常站点继续同步；若任务本身成功、但仍有站点本地受阻，Agent 以 **78** 退出，使 systemd 显示本轮未全部完成。可用 `systemctl show lanqin-cert.service -p ExecMainStatus` 核对。这不是配对失效（77），也不会回退已经提交的程序包。旧主控拒绝新分类时以 `validation_failed` 兼容重报，保留全部站点和受阻状态。处理完毕后用 `sudo lanqin-node cert sync` 复核。

**宝塔统计兼容**：有授权基线的站点，如果宝塔只在 server 层新增一行 `include /www/server/panel/vhost/nginx/extension/<本站 SNI>/*.conf;`，分机会在每次校验时核对除允许调参项以外的配置是否仍与原授权一致，并检查目录权限、唯一匹配的 `site_total.conf` 和指向本机统计套接字的标准日志指令。通过后无需重新授权，也不会改写授权摘要。其他配置变化仍须人工复核。遇到 `site policy unavailable`，先运行 `sudo lanqin-node cert list` 定位站点，不要自动更新摘要或重新配对。

**已有 HTTPS 接管**：

- 本机交互授权会汇总已知的宝塔系统配置；带业务域名或证书指令的配置仍单独检查。若 root 所有的普通私钥文件仅多出组或其他用户的读取权限，会显示站点、路径及建议模式（例如 `644 → 600`）。确认无非 root 服务依赖后，输入 `y` 立即收紧权限，回车则跳过。修复前后都会执行 Nginx 配置检查，不重载服务。修复和站点授权分开确认，取消后续授权不会恢复原先过宽的权限。非交互同步和检查不会修复权限。
- 读取 `/www/server/panel/vhost/nginx/*.conf`，适配明确、单独成行的 `server_name`、`ssl_certificate`、`ssl_certificate_key`，证书和私钥须分别指向 `/www/server/panel/vhost/cert/<站点>/fullchain.pem`、`privkey.pem`。不处理变量、动态路径、多套证书、只给通配符而无具体 SNI 的配置。私钥仅限 root 访问，相关文件和父目录不得为符号链接或对组、其他用户可写；不要为了通过检查而放宽权限。
- 依赖 `/www/server/nginx/sbin/nginx` 及本地 `127.0.0.1:443` 对所选 SNI 返回实际文件对应的有效、受信任证书。使用内置 WebPKI 公共根，私有 CA、自签证书或已过期站点可能无法接管。一次最多 64 个站点，每站 1–25 个纯 DNS SAN。
- 先在本地排查并停止同站点的宝塔、cron 或其他自动写入任务。程序不接管宝塔续签设置。全选不会开启窗口外初始接管；如有需要，请使用 `m` 逐项确认。注意同一目录的其他虚拟主机也会受到证书切换影响。
- 只有本地管理员能改站点清单。重选会使未完成的本地请求失效；先暂停对应 DNS 计划，核对 SAN 和指纹后重建。切勿共享分机身份、私钥、备份或复用主控已有私钥。

<a id="local-cli"></a>

### 本地菜单与命令行

**忘装了一个组件？** 在分机执行 `sudo lanqin`，选 `10. 组件管理`。也可以直接进入 SSH、SSL 或网站授权菜单，缺少对应组件时会询问是否补装，回车默认不改动。菜单补装优先复用本机验签缓存，缓存不可用时询问是否切换到已配置的在线下载源。补装证书时优先发现已关联的 DNS，无须手输地址和密钥。补装 SSH 不会自动启用 Fail2ban；如需防护，在菜单另行确认。

- `sudo lanqin-node components list`：查看两项组件、证书定时器及 Fail2ban 状态。定时执行的证书服务在两次检查间处于 inactive 属于正常现象。
- `sudo lanqin-node components install cert` 或 `components install ssh`：只补缺失项，不覆盖正在运行的另一组件。
- `sudo lanqin-node components repair cert` 或 `components repair ssh`：重新安装指定组件，保留已有配对和授权；与 `cert repair`、`ssh repair` 的**重新配对**不同。证书组件恢复后会同步一次。原生 Hub 同机时 SSH 组件须由 Hub 安装器维护。
- `sudo lanqin-node components check`：将已装程序及 systemd 文件与本地签名包比对，不修改文件。分组件升级导致版本不同也会报告差异。`11` 仍为卸载菜单。

在分机终端输入 `sudo lanqin` 打开中文菜单，`0` 返回或退出。安装器不会覆盖已有的同名 DNS 主控程序。若有冲突，统一使用 `sudo lanqin-node`，也可以指定绝对路径 `/usr/local/bin/lanqin-node`。菜单没有监听端口，不接受主控下发的命令。

**升级旧分机**：先按第 2 节验签并提取本次发行包内的 `install.sh`。仅有 SSH 监控时执行 `sudo bash ./install.sh --cli` 即可保留原配对；已有旧证书组件时执行 `sudo bash ./install.sh --cert-update`，同时更新 Helper 支持的本地操作。新安装 `--signed-ssh`、`--cert`、`--both` 均自动带上菜单。旧版 Hub 下载的 SSH 单行命令不含该 CLI。

| 命令（以下用不会与 DNS 冲突的入口） | 用途 |
| --- | --- |
| `lanqin-node status`、`lanqin-node version` | 查看本机名称、组件状态或工具版本，不需要 root |
| `sudo lanqin-node doctor` | 检查已安装模块、HTTPS 入口和发行签名，不发起证书同步 |
| `sudo lanqin-node doctor --json` | 脱敏报告：仅含工具版本、架构、布尔检查结果和队列计数，不包含主机名、IP、站点、日志或命令原文；检查异常时仍打印 JSON 并返回非零退出码 |
| `sudo lanqin-node logs cert -n 80` | 按组件查看 systemd 日志；可选 `ssh`、`cert`、`all`，行数 1–1000 |
| `sudo lanqin-node ssh status`、`sudo lanqin-node ssh restart` | 查询或重启 SSH 监控，不是重启 sshd |
| `sudo lanqin-node cert status`、`sudo lanqin-node cert sync` | 定时器、Helper 套接字、最近执行结果；触发一次同步，仍受本地策略限制 |
| `sudo lanqin-node cert list`、`sudo lanqin-node cert check` | 列出站点 ID、SAN、到期时间及指纹，或验证本地 HTTPS、证书链和指纹 |
| `sudo lanqin-node cert preflight` | 使用与实际部署相同的临时 systemd 服务检查 Nginx 并提示未完成事务，不安装证书、不重载。 |
| `sudo lanqin-node cert auto` | 一次扫描本机全部已授权站点，按需批量迁移、隔离预检、恢复遗留事务、检查证书并启动同步。仅本机交互确认。 |
| `sudo lanqin-node cert migrate [--apply]` | 预览历史 HTTPS 原生迁移；加 `--apply` 非交互执行符合条件的迁移，不触发同步。 |
| `sudo lanqin-node cert trust` | 仅修改上游信任证书，输入序号选择单站，或输入 `a` 批量扫描。不重载、不恢复事务、不启动同步。 |
| `sudo lanqin-node cert recover` | 定时器已停止且没有同步运行时，由本机管理员确认后启动隔离恢复服务，可能回滚和重载。不是重新签发。 |
| `sudo lanqin-node cert authorize` | 批量追加新授权或确认旧 HTTPS 基线，保留已授权站点及在途请求；不同于 `--cert-sites` 全量重选 |
| `sudo lanqin-node cert revoke` | 选择一个站点并确认，只撤销本地授权，不吊销 CA 证书或删除文件。也可指定完整站点 ID |
| `sudo lanqin-node fail2ban status`、`enable`、`disable` | 查看、启用或撤回本安装器管理的 SSH 防护规则 |
| `sudo lanqin-node ssh repair` | 在本机输入新的 SSH Hub 地址与单次码。旧身份需在原主控撤销 |
| `sudo lanqin-node cert repair` | 优先自动发现关联的 DNS，在 DNS 主控确认后换绑，不需要手输地址和配对码 |
| `sudo lanqin-node update --check --from /路径/发行目录` | 核验目录内的归档与同名 `.sig`，显示 SHA-256，不更新、不联网发现版本 |
| `sudo lanqin-node update cert --from /路径/发行目录` | 可选 `ssh`、`cert`、`all`；默认更新已安装组件，随包更新 CLI。不传 `--from` 时使用在线源 |
| `sudo lanqin-node uninstall` | 交互选择 `ssh`、`cert`、`cli` 或全部卸载。仅移除 CLI 不影响服务 |
| `sudo lanqin-node uninstall all` | 卸载 SSH 监控、证书组件、Helper、定时器及本机 CLI 和安装缓存。保留配对、配置、队列和站点授权 |
| `sudo lanqin-node uninstall all --purge` | 额外清除本机配对、SSH 待发队列、下载源、站点授权及待签发状态。交互时输入 `PURGE` 确认。重装需重新配对 |

在「11. 卸载组件」中选择 4 或 5 也可执行上述两种全卸载。仅在分机本机操作，无需联网或执行缓存脚本。明确指定 `all` 后可加 `--yes` 跳过确认，含 `--purge` 时不可恢复本机配对。请先在两端后台分别撤销不再使用的分机身份。

两种方式都保留线上证书和私钥、历史回滚备份、独立发行公钥、系统服务账户以及 Fail2ban 防护；不删除主控记录、系统日志或第三方文件。检测到同机原生 Hub、证书事务未恢复或服务未停止时拒绝继续清理。请先处理异常再重试。

授权变更在本机立即生效，下一次同步反映到 DNS。若希望立即刷新，可另执行 `sudo lanqin-node cert sync`。菜单不使用 `--yes`；批处理可以在明确指定目标后使用该参数确认，不能代替站点授权、配对码或发行验签。自动化脚本可使用 `--help` 查询参数和非零退出码判断失败。原生 Hub 同机时，CLI 禁止换绑、更新或卸载其 SSH 组件。

安装器在 `/usr/local/lib/lanqin-node/release/` 保存仅 root 可访问的签名包及签名，后续维护由本地 CLI 在私有临时目录重新验签。请保留独立公钥，不把签名私钥放到分机。缺失缓存时通过已验签发行包的 `--cli` 补装。

## 3. Hub 联动（可选）

Hub 可用 [Docker](DOCKER.md) 或原生模式，需使用包含新代码的构建并启用管理面板。升级反向代理规则：[Nginx](deploy/nginx.conf) / [Caddy](deploy/Caddyfile)。机器接口保留 Bearer，禁止缓存及注入 Cookie 或浏览器挑战。原有分机路由保留，增加：

- `GET /api/v1/apps/info` 和 `GET /api/v1/apps/nodes`；
- `POST /api/v1/cert-pair`（SSH 分机提交短时请求摘要）与 `POST /api/v1/apps/pair-claim`（DNS 确认领取）。反代须放行两条新路由并保留 Authorization；
- `POST /api/v1/apps/cert-status` 和 `POST /api/v1/apps/alerts`；
- `GET/POST /ui-api/apps` 只给管理员同源浏览器，保留管理 Cookie、Origin 和 Host，变更要求动态码。批量授权请求体上限 64 KiB；使用旧 Nginx 示例时请同步此接口的独立规则。

在 Hub「关联应用」填写 DNS HTTPS 根地址，选择分机授权模式并验证动态码。把一次性显示的应用凭据交给 DNS 管理员，在 DNS「关联应用」确认 Hub 公网 HTTPS 地址、完成身份验证并保存。已有应用无需重新创建或轮换凭据。两端保持独立登录。

- **自动关联**：管理员显式启用后，现有及新增 SSH 分机可以主动申请。DNS 仅看到申请中的分机及已授权分机；管理员核对编号和识别码，分机完成领取后才正式授权。不按 IP、主机名或别名推测关系。
- **指定分组**：只有选定组的分机可申请；移出允许范围后立即解除授权并取消待处理申请。
- **手动授权**（默认，含升级前的应用）：仅允许勾选的分机。三种模式都以禁止名单为先。申请有效期 10 分钟，已授权和待配对分机合计最多 500 台。

**Telegram 证书提醒**：先升级 Hub，再升级 DNS 主控。新版 Hub 在 `/api/v1/apps/info` 返回 `alert_site: true`，允许 DNS 在证书事件中附带 `site`（一个证书域名，可为 `*.example.org`）。启用 Telegram 后，部署成功、签发失败、即将到期等提醒会列出服务器别名和这个域名。同一服务器、同一类事件按域名分别去重，10 分钟内不同域名的提醒互不覆盖。旧版 DNS 不传域名时仍按原模板投递。接入、离线和恢复提醒不含域名，证书摘要也不含域名，Hub 不接收证书内容或私钥。

证书提醒单独排队，队列中的域名随记录保留最多约 7 天。请确认 Telegram 收件人有权查看这些域名；不要在服务器别名中放入 IP 或敏感值。结果在「通知中心 → 投递记录」中查看。切换机器人或收件人、暂停 Telegram 会取消待发证书提醒，停用期间的新提醒不会补发。

**可选注册到期提醒**：Hub 配置群组消息路由并将「域名注册到期」设为非关闭策略后，启用中的 Telegram 会在应用信息中声明 `domain_alerts: true`。DNS 管理员还需在关联应用中单独允许发送。已授权应用使用 `POST /api/v1/apps/alerts` 的 `domains` 数组（每批 1–20 条），每条仅包含 `site`、UTC 日期零点时间戳 `expires` 和阶段 `stage`（30、7、0）。它是应用级域名提醒，不归属于某台分机。按应用、域名、日期及阶段去重，记录最长约 45 天，吊销应用会清除。服务器证书到期仍使用原有分机事件，互不替代。

轮换后立即在 DNS 更新凭据；修改范围只清理被移除分机的摘要及待发提醒。解除联动时先在 DNS 解绑并在 Hub 吊销。Hub 在线恢复业务快照会解除当前授权、清空证书摘要和待处理申请，恢复后须重新关联，不使用旧快照恢复联动凭据。

### 已有 SSH 分机一键配对 DNS

两端及分机安装器都要支持新版协议。分机执行 `sudo lanqin → 10 → 补装 SSL 证书管理`，本机选好站点后核对自动发现的地址并回车。在 DNS「服务器管理」核对 SSH 编号与 10 位识别码，点击「一键配对」，无需新建节点或传递 DNS 密钥。手动模式仍需先在 Hub 授权此分机。

若两种组件都已接入、仅缺少映射，更新分机包后在本机运行 `sudo lanqin-node cert associate`，核对 DNS 地址，在 DNS 确认系统识别出的原节点。两端分别验证自己的分机凭据，不重新发码、不更换证书身份、不暂停计划或清除订单。地址不一致、任一侧已有映射时不会覆盖。此操作与换绑用的 `cert repair` 不同。

请求有效期 10 分钟，只能领取一次。申请时按 `m` 改用手动方式，按 `q` 取消。没有可用的授权或原生 Hub 同机时，可改用 DNS 面板自带单次码的验签安装命令。SSH 长期凭据仅用于原 Hub，DNS 独立发放证书身份。密钥和证书目录仍由本机控制。

**恢复或换绑**：v1.10.0 的 `cert repair` 会直接提示输入地址和配对码。先将 DNS 升级到支持「重新配对」的版本，在分机用 `sudo lanqin-node update cert` 获取包含新安装器和证书 Agent 的已验签版本。确认更新成功后，如确需换绑，执行 `sudo lanqin-node cert repair`。核对发现的 DNS 地址，在 DNS「服务器管理」确认编号和识别码。无映射时选「一键配对」；已有映射选「重新配对」，不必先撤销节点。新凭据领取时旧证书凭据失效，原节点编号、别名和历史保留，未完成订单清除，原计划暂停。同步后重新核对站点并按需恢复计划。取消或拒绝不删除本机原身份。

重装保留身份时先按原配对同步，仅当同步明确返回 HTTP 401 且终端可交互时，才询问是否通过现有 SSH 身份重新配对。也可能是反代未转发 Authorization。其他失败先执行 `sudo lanqin-node logs cert -n 40`，核对网络、TLS、Helper 和站点授权，不要删除配置文件。

## 4. 运维与验收

**单站校验失败**：先升级 DNS 主控，再升级分机证书组件。授权清单中某个站点校验失败时，分机会保留它的 ID 和域名，使用固定类别报告异常，不会泄露本机路径或把它当作新站点。主控仅停止该站点的任务下发，修复后再次同步即可。旧主控拒绝异常清单时不会删掉该站点重发，以免误撤原计划。

**宝塔删除站点**：标准单域名站点的同名 Nginx 配置消失后，只读核对普通站点库 `site.db` 的 `sites`、`domain` 和其他 Nginx 站点文件。如果存在 Docker 面板数据或已有 Docker 授权，还要检查 `docker.db` 的 `docker_sites`、`docker_domain`、`dk_sites`、`dk_domain`，以及 `/www/dk_project/sites/<项目>/<项目>.json` 的项目名和域名列表。纯 Docker 环境可以用另一个同时存在于配置、Docker 表和项目 JSON 中的站点证明面板正常。不要求普通站点表有数据。

任何域名、别名、可能覆盖该域名的通配符或其他站点引用均阻止自动退出。项目残缺、链接异常、数据库缺表、读取失败、没有其他正常站点或存在待处理请求时，不视为已删除。只有连续确认 10 分钟均已删除才会退出托管。观察间隔超过 3 分钟、时钟回退或证据中断将重新计时。不会删除证书、私钥、备份或 DNS 记录，也不会吊销证书。分机在 `/var/lib/lanqin-helper/retirement.json` 记录退出状态；下次本机保存授权清单时才整理只读配置。已退出的站点重建后需要重新授权。

无法完成删除核对时，可运行 `sudo journalctl -u 'lanqin-cert-helper@*' --since '1 hour ago'` 查看“宝塔站点退出检查暂停”。同一原因连续出现时每 10 分钟提示一次，本机 `retirement-warning.json` 只记录提示时间和脱敏类别，不影响退出判定。

使用 `sudo lanqin-node cert list` 核对站点。不能确认已删除时（例如多域名证书、非标准路径、最后一个站点、宝塔库不可读或有待处理订单），分机继续报告异常，不自动清理。确认已永久删除才执行 `sudo lanqin-node cert revoke <完整站点 ID>`，再执行 `sudo lanqin-node cert sync`。

**反代参数调整**：允许在 `server` 或 `location` 中单独成行的代理连接、发送与读取超时、上传大小、响应和请求缓冲开关、`proxy_buffer_size`、`proxy_buffers`、`proxy_busy_buffers_size`、`proxy_temp_file_write_size`、`client_body_buffer_size`、分块传输、无效请求头处理开关及无语义空白行变化。域名、证书路径、反代目标、上游 TLS 校验和其他指令仍受原授权约束。HTTP 首签须能用受保护的备份重建原授权摘要，否则不自动接受更改。

**原生 HTTPS 升级**：新授权自动保存配置基线。旧版原生 HTTPS 授权没有记录反代目标，升级后仍按旧授权校验；请在本机核对配置后执行 `sudo lanqin-node cert authorize`，选择 `m` 可只确认旧站点基线。不会因此更换证书或重置在途订单。无法安全解析的语法按原文严格校验；改动反代目标等敏感配置时必须重新授权。

**宝塔保存后重生成**：标准 Docker 反代项目在本机确认时，额外记录经识别的 `ssl_info.ssl_conf` 模板和业务配置摘要。原始校验不通过时，只有与已确认模板相符的完整 SSL 段及受支持的 HTTP/2、HTTP/3、QUIC 组合才做等价比较。模板可能包含 TLSv1.1，HTTP/3 组合可能包含会话票据和 0-RTT；请在确认前审阅。兼容检查不会主动启用这些功能，也不会执行模板或改写授权摘要。缺失 443、错误证书路径、域名或反代变化、不同套件、取消 HSTS、未知指令或同时修改模板和站点策略时均不能靠此规则通过。自定义模板继续使用原有严格校验。

### 1.20.1：域名反代与隔离预检

部署前的 `nginx -t` 检查整棵配置树。即使本次签发的是静态站点 A，站点 B 的域名反代也可能在加载时查询 DNS。旧版写证书的 Helper 只能访问回环地址；宿主机直接连接非回环 DNS 时，普通检查可以通过而隔离检查失败。**真实的域名不存在或配置错误仍会终止部署**，不能跳过检查。

- Helper、恢复服务、宝塔原生切换服务仍为 `IPAddressDeny=any` 和 `IPAddressAllow=localhost`。部署前、写入后、回滚和原生切换都等待独立的临时服务检查，检查成功才允许下一步。该服务只能按程序内的固定路径执行 `-t` 或 `-s reload`，对证书和配置只读，不能读取 Helper 事务目录或 Agent 身份。Agent 没有传入命令、路径、服务属性或解析器地址的接口。
- `deploy/systemd/nginx-guard.properties` 编译进 Helper，不是需要手工复制的单元。每条命令重新读取 `/etc/resolv.conf`，支持指向可信文件的符号链接、NetworkManager、systemd-resolved。仅使用回环 Stub（如 `127.0.0.53`）时不新增例外，也不读取 Stub 背后的上游地址。直连或混合列表按实际配置的非回环 IPv4/IPv6 地址去重，分别放行 /32、/128，包括内网地址。规则随进程所在临时服务回收，不写持久 drop-in；DNS 切换时若一次操作失败，下一次会重新读取。
- 文件不可信、超过 64 KiB、地址不合法（包括带接口区号的 IPv6）、非回环地址超过 16 个时，仅允许回环，记录提示。单次 Nginx 命令限时 12 秒，服务运行上限 15 秒。隔离服务无法启动时不退回宿主机执行部署。原 Helper 的自定义 drop-in 不会自动继承到独立服务，若有额外合规限制请先核对临时服务策略。
- `IPAddressAllow` 限定的是 IP，不是端口；直连 DNS 的临时进程可访问这些地址的其他端口。严格要求端口隔离的环境应使用可信本地 Stub。依赖宿主机 systemd 和内核支持 cgroup IP 过滤；安装器探测启动能力不等同于验证内核确实拦截流量，试点时必须做拒绝访问对照测试。

**升级和回退**：先备份站点、证书、Helper 状态、现有签名包与自定义服务配置。发布方完成签名并分发后，用 `sudo lanqin-node update cert` 或 `sudo lanqin-node update cert --from /路径/发行目录`。升级自动更新随包隔离策略，但只预览历史 HTTPS 迁移，不替管理员改写站点。证书定时器本身不负责下载升级。安装器按内容、所有者和模式比对单元，只在有变化时显式执行 `daemon-reload`。部署锁忙或同步、恢复、原生切换进行中时请稍后重试，不要强停服务。

在线更新全部组件时，即使 CLI 已是同版，仍比对已安装组件和已验签包，以便继续上次中断的升级。证书升级会用临时服务的实际隔离属性运行 `/usr/bin/true`，不加载业务配置。原定时器处于暂停状态时仍会只读检查，但不会启用定时器或立即同步；组件重装与首次安装不属于此暂停保留流程。若回退中未能恢复文件或重读单元，安装器将保留快照，不自动重启服务。

新建续签事务会在本机 journal 中记录切换前后的整条证书链和私钥摘要。允许恢复本事务两次文件替换之间的中间状态；若备份已损坏或检测到其他工具换过文件，停止覆盖并保留现场。旧 journal 仍可读取，但缺少新摘要，须额外核对原有备份。不要同时使用其他程序写入同一证书目录。

显式证书升级会在切换前暂存证书组件程序、单元及随包 CLI 和签名缓存。安装、重读单元或启动套接字/定时器失败时尝试恢复原文件和原运行状态；若回退失败保留提示中的快照，停止后续升级并人工核对。此保护不覆盖断电、强杀或已提交后发生的同步错误。若需撤回已发布版本，应通过更高版本号的已签名修正版，不绕过防降级检查。证书部署是独立事务：预检失败不写证书、不占用重载冷却；写入后复检、重载或 HTTPS 指纹验证失败会尝试回滚，失败保留 journal 进入恢复流程。

**已有临时放行**：安装器保留管理员 drop-in（包括 `90-local-dns.conf`），不会擅自删除。核查 `systemctl cat lanqin-cert-helper@.service`，通过 `sudo lanqin-node cert preflight` 后，单独备份并移出仅用于临时 DNS 放行的配置，执行 `sudo systemctl daemon-reload`，再次检查并验证实际部署。不要撤销其他安全限制。

**诊断与试点**：

1. 查看 `journalctl -u 'lanqin-cert-helper@*' -u lanqin-cert.service --since today`。本机只从错误输出提取类别及符合格式的宝塔站点配置文件名和行号；不要上传 `nginx -T`。结果接口沿用原 `state`，新增可选 `error` 对象，字段为 `stage`、`error_code`、`message`、`suggestion`。主控返回 400、409 或 422 时仅去掉扩展字段重报一次，不重复部署。旧主控可能只显示 `preflight_failed`，详细字段的保存和展示需 DNS 主控支持。
2. 在隔离试点机分别验证静态、IP 反代、跨站域名反代，切换内网 IPv4、IPv6、Stub 和符号链接目标后重复预检。确认无旧地址残留；用同策略的测试单元验证非授权地址仍不可达。重复升级、重启后复测。未知域名应报 `nginx_dns_resolution_failed`，错误指令应报 `nginx_config_invalid`，均不得改变旧证书。
3. 仅在试点环境注入重载失败，核验 `rolled_back` 或 `rollback_failed` 及 journal。成功时用 `openssl x509 -in <站点目录>/fullchain.pem -noout -fingerprint -sha256` 和 `openssl s_client -connect 127.0.0.1:443 -servername <站点域名> </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256` 比对叶证书，并核对真实业务入口。

### Nginx 信任文件与 ProtectHome

**推荐：一台服务器执行一次 `sudo lanqin-node cert auto`**，也可从「SSL 证书管理 → 一键检查与修复全部已授权站点」进入。它只处理本机已有授权，不会给新站点授权或更改主控的暂停状态。已经迁移且指纹一致的站点自动略过。无变更、无遗留事务且定时器正常时，只做检查。

如有待办，先核对清单、完整指纹、站点和备份，确认没有其他写入程序后，输入一次 `y`；直接回车取消。工具会暂停定时器，先为整批站点准备备份，再统一检查宿主机及隔离环境。写入或检查失败时尝试逆序恢复本批配置，不覆盖外部改动。通过后若有遗留事务，会启动隔离恢复服务（可能还原旧证书并重载 Nginx）；否则本次有配置变更时会重载 Nginx。站点检查通过后，启动套接字并立即同步一次，成功后启动定时器。若中途失败，排除原因后重新运行；不要删除 journal。上游证书变化仍须本机确认，日常网站证书续签由原定时器负责。以下是需要单独操作时的分步流程。

如果普通 `nginx -t` 正常但隔离预检失败，先核对受保护目录的引用。不要关闭 `ProtectHome`、放开整个 home 或关闭 `proxy_ssl_verify`。预检失败不会写入线上证书、重载时间戳或部署日志文件 journal。先升级 DNS 主控使其能够记录新增的固定状态码，再升级分机。已签发订单在临时阻塞时保留；不要通过暂停再恢复计划来重试临时故障，这会清空订单。

1. 对遗留事务，先停止 `lanqin-cert.timer` 并等待当前同步结束。备份网站配置、证书文件对及 Helper 状态。升级遇到 journal 时安装器只更新程序和服务文件，保留现场，不自动恢复或启动同步。已有的 systemd 开机恢复策略仍生效。
2. 在目标机器执行 `sudo lanqin-node cert preflight`。若有 journal，即使预检通过也会提示仍需恢复。实际部署前将重新读取 DNS 并再次检查。
3. 如果已授权的普通 HTTPS 站点具有单独成行的 `proxy_ssl_verify on;` 和唯一的 `proxy_ssl_trusted_certificate /home/<项目>/certs/server.crt;`，使用 `sudo lanqin-node cert trust` 选择站点。只接受 /home 下单层项目目录、无符号链接、可信目录、单张有效期内的公开 PEM 证书。上级目录须归 root，末两级允许容器 UID 65532。多证书链、私钥、动态路径、通过 include 定义的指令和首签绑定配置交由管理员核对。向导不接受路径或远程授权，不支持 --yes。
4. 与可信来源独立比对完整 SHA-256，输入 `y` 确认，直接回车取消。副本写到 `/etc/lanqin/trust/<指纹>.crt`，原配置备份位于 `/var/lib/lanqin-helper/trust-*.bak`；向导只改动该条信任路径，检查失败且没有外部改动时恢复配置，不重载。更新上游证书后需要再次运行向导、独立核对新指纹；不会自动信任新文件。
5. 有遗留事务时，在确认无其他写入后运行 `sudo lanqin-node cert recover`；无事务时由管理员按维护流程检查并重载 Nginx。核对 `sudo lanqin-node cert check`、真实业务入口、上游 HTTPS 和主控状态后，再启动 `sudo systemctl start lanqin-cert-helper.socket lanqin-cert.timer`。若原计划因回滚失败已暂停，需单独核对再恢复；恢复旧证书不代表部署了新证书。

```bash
systemctl status lanqin-cert.timer lanqin-cert-helper.socket
systemctl list-timers lanqin-cert.timer
journalctl -u lanqin-cert.service -u 'lanqin-cert-helper@*' --since today
# 在本机主动检查一次，不绕过安全策略
sudo systemctl start lanqin-cert.service
```

- DNS 先做预演，确认 TXT 已清理；预演不下发证书。暂停旧面板部署计划后再建正式计划。新版分机完成同步后约 60–70 秒再次检查。正式订单提交 CSR 后在同一轮短暂查询进度，整批最多 12 次、查询窗口 35 秒；未就绪的订单交给后续同步，不会重新提交 CSR。旧分机需要更新证书组件及 systemd 定时器才生效。每站每滚动 24 小时最多三次新请求，全机正常重载间隔至少 10 分钟，失败时回滚另行重载。确认新指纹及业务入口后才逐步移除旧宝塔 API 权限。
- 本机 Helper 的状态及恢复材料在 `/var/lib/lanqin-helper`，包含敏感私钥。使用 root 受控加密备份，部署历史保留最近两份成功切换前的快照。不要分享目录或覆盖现场。若出现站点路径漂移或回滚失败，暂停 DNS 计划与节点定时器，核对本地文件及日志。确认无其他工具写入后，按上面的步骤恢复；若仍失败，由管理员恢复原有匹配文件对，先检查 Nginx 配置再平滑重载，并验证 SNI。重新启用定时器前先解决冲突。
- DNS 备份不含节点私钥。恢复 DNS 后使用新的证书配对码和 `--cert-repair`，重新确认每个计划及映射。停管需分别吊销主控身份、本地取消授权并按需卸载。
- 生产前以隔离试点验收验签失败、未授权站点不可用、拒绝不匹配证书、重载失败回滚、服务中断恢复、撤销与双平台分别离线等情形。本文是部署流程，不代表已完成实际 Linux、Telegram、公开 CA 或线上站点验证。
