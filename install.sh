#!/usr/bin/env bash
# SSH-TG Rust installer. Release builds inject their own owner/repository below.
set +x
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fail() { printf '错误：%s\n' "$1" >&2; exit 1; }
case $(uname -sm) in
    'Linux x86_64') arch=x86_64 ;;
    'Linux aarch64'|'Linux arm64') arch=aarch64 ;;
    *) arch=unsupported ;;
esac
case ${1:-} in
    --cli|--cert|--both|--cert-update|--cert-uninstall|--cert-sites|--cert-repair|--signed-ssh|--signed-ssh-update)
        bundle=$(cd -- "$(dirname -- "$0")" && pwd -P)
        [[ $arch != unsupported ]] || fail '仅支持 x86_64 或 ARM64 Linux。'
        archive=lanqin-node-linux-$arch.tar.gz
        (( EUID == 0 )) || fail '请使用 sudo 执行'
        [[ -f /etc/lanqin-release.pem && ! -L /etc/lanqin-release.pem ]] || fail '缺少独立发布公钥'
        trust_mode=$(stat -c %a /etc/lanqin-release.pem)
        if [[ $(stat -c %u /etc/lanqin-release.pem) != 0 ]] || (( (8#$trust_mode & 022) != 0 )); then
            fail '发布公钥必须由 root 持有，且不能允许组或其他用户修改'
        fi
        temp=$(mktemp -d /var/tmp/lanqin-node.XXXXXXXX)
        trap 'rm -rf -- "$temp"' EXIT
        cp -- "$bundle/$archive" "$temp/package"
        cp -- "$bundle/$archive.sig" "$temp/signature"
        openssl dgst -sha256 -verify /etc/lanqin-release.pem -signature "$temp/signature" "$temp/package" || fail '发行签名不可信'
        tar -xzf "$temp/package" -C "$temp" --no-same-owner
        [[ -s $temp/ssh-tg-agent-linux-$arch.tar.gz ]] || fail '发行包架构不符'
        cmp -s "$0" "$temp/install.sh" || fail '安装器版本与签名包不符'
        bash "$temp/node-install.sh" "$@"
        exit 0 ;;
esac
usage() {
    printf '%s\n' '本地管理：--cli 仅增装本机管理工具；已安装后使用 sudo lanqin-node'
    printf '%s\n' '独立验签安装：--cert | --both | --signed-ssh；维护：--cert-sites | --cert-repair | --cert-update | --cert-uninstall | --signed-ssh-update'
    printf '%s\n' '用法：sudo bash install.sh --hub|--agent [--reconfigure] [--no-hardening]' \
        '      sudo bash install.sh --update|--setup-bot|--setup-admin|--setup-visitor|--uninstall' \
        '      sudo bash install.sh --harden|--hardening-status|--undo-hardening' \
        '新装默认尝试启用 SSH Fail2ban；--no-hardening 跳过。升级和卸载不改变防护。'
}
mode=''
reset=0
join=''
hardening=auto
for arg in "$@"; do
    case $arg in
        --join=*)
            [[ -z $mode && $arg == --join=https://?* ]] || fail '一键安装需要总控 HTTPS 地址。'
            mode=agent
            join=${arg#--join=}
            ;;
        --hub|--agent|--update|--setup-bot|--setup-admin|--setup-visitor|--uninstall|--harden|--hardening-status|--undo-hardening)
            [[ -z $mode ]] || fail '请选择一个操作'; mode=${arg#--} ;;
        --no-hardening) hardening=skip ;;
        --reconfigure) reset=1 ;;
        --help|-h) usage; exit 0 ;;
        *) usage; exit 2 ;;
    esac
done
[[ -n $mode ]] || { usage; exit 2; }
[[ $reset == 0 || $mode == hub || $mode == agent ]] || fail '--reconfigure 仅用于安装'
[[ $hardening == auto || $mode == hub || $mode == agent ]] || fail '--no-hardening 仅用于安装'
printf 'SSH-TG Notify · Rust Edition\n'
[[ $arch != unsupported ]] || fail '仅支持 x86_64 或 ARM64 Linux。'
(( EUID == 0 )) || fail '请使用 sudo bash install.sh 运行。'
[[ -d /run/systemd/system ]] || fail '需要 systemd。'
command -v flock >/dev/null || fail '需要 util-linux (flock)。'
exec 9>/run/ssh-tg-installer.lock
flock -n 9 || fail '另一安装任务正在运行。'
conf=/etc/ssh-tg
# BEGIN SSH protection. Also embedded verbatim in the Hub's one-line installer.
f2b_root=/etc/fail2ban
f2b_jail=$f2b_root/jail.d/99-ssh-tg-notify.local
f2b_stamp=$conf/fail2ban.sha256
f2b_unit=fail2ban.service

ssh_ports() {
    local ports='' listeners='' unit output line endpoint port socket=0
    # Socket activation may override Port in sshd_config (notably Ubuntu).
    for unit in ssh.socket sshd.socket; do
        if systemctl is-active --quiet "$unit"; then
            socket=1
            output=$(systemctl show -p Listen "$unit") || return 1
            while IFS= read -r line; do
                [[ $line == Listen=*' (Stream)' ]] || continue
                endpoint=${line#Listen=}; endpoint=${endpoint% (Stream)}
                port=${endpoint##*:}
                [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || return 1
                [[ ,$ports, == *",$port,"* ]] || ports+=${ports:+,}$port
            done <<< "$output"
        fi
    done
    if (( ! socket )); then
        output=$(sshd -T 2>/dev/null) || return 1
        while read -r line port _; do
            if [[ $line == listenaddress && $port == *:* ]]; then
                port=${port##*:}
                [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || return 1
                [[ ,$listeners, == *",$port,"* ]] || listeners+=${listeners:+,}$port
                continue
            fi
            [[ $line == port ]] || continue
            [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || return 1
            [[ ,$ports, == *",$port,"* ]] || ports+=${ports:+,}$port
        done <<< "$output"
        # An explicit ListenAddress may use a different port than the global Port.
        if [[ -n $listeners ]]; then ports=$listeners; fi
    fi
    [[ -n $ports ]] || return 1
    if [[ -n ${SSH_CONNECTION:-} ]]; then
        read -r _ _ _ port <<< "$SSH_CONNECTION"
        [[ $port =~ ^[0-9]+$ && ,$ports, == *",$port,"* ]] || return 1
    fi
    printf '%s\n' "$ports"
}

f2b_owned() {
    [[ -f $f2b_jail && ! -L $f2b_jail && -f $f2b_stamp && ! -L $f2b_stamp ]] || return 1
    local digest
    digest=$(sha256sum "$f2b_jail") || return 1
    [[ $digest == "$(<"$f2b_stamp")" ]]
}

f2b_pristine() {
    local file
    [[ ! -L $f2b_root && ! -L $f2b_root/jail.d && ! -L $conf ]] || return 1
    for file in "$f2b_root"/{jail,fail2ban}.local "$f2b_root"/{jail,fail2ban,filter,action}.d/*.local "$f2b_root"/jail.d/*.conf; do
        [[ -e $file || -L $file ]] || continue
        [[ ! -L $file ]] || return 1
        case $file in
            "$f2b_jail") f2b_owned || return 1 ;;
            "$f2b_root"/jail.d/defaults-debian.conf|"$f2b_root"/jail.d/00-firewalld.conf|"$f2b_root"/jail.d/00-systemd.conf) ;;
            *) return 1 ;;
        esac
    done
}

f2b_status() {
    local ports retry window ban
    command -v fail2ban-client >/dev/null || { printf '未安装 Fail2ban。\n'; return 1; }
    if f2b_owned; then
        printf 'SSH-TG 管理的防护：%s\n' "$f2b_jail"
        ports=$(ssh_ports) || { printf '无法确认当前 SSH 端口。\n' >&2; return 1; }
        if [[ $'\n'$(<"$f2b_jail")$'\n' != *$'\n'"port = $ports"$'\n'* ]]; then
            printf 'SSH 端口与原防护规则不符，请核对后重新配置。\n' >&2
            return 1
        fi
        printf '防护端口：TCP %s\n' "$ports"
    else printf '未接管 Fail2ban，以下为系统现有状态。\n'; fi
    systemctl is-active --quiet "$f2b_unit" || { printf 'Fail2ban 未运行。\n'; return 1; }
    fail2ban-client status sshd || return 1
    retry=$(fail2ban-client get sshd maxretry) || return 1
    window=$(fail2ban-client get sshd findtime) || return 1
    ban=$(fail2ban-client get sshd bantime) || return 1
    printf '失败上限：%s，统计窗口：%s 秒，封禁：%s 秒\n' "$retry" "$window" "$ban"
}

f2b_packages() (
    umask 022
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    local manager
    local -a firewall=()
    if systemctl is-active --quiet firewalld.service; then
        command -v firewall-cmd >/dev/null || return 1
    elif ! command -v nft >/dev/null && ! command -v iptables >/dev/null; then
        firewall=(nftables)
    fi
    if command -v apt-get >/dev/null; then
        local -a apt=(apt-get -o Acquire::Retries=1 -o Acquire::http::Timeout=15 -o DPkg::Lock::Timeout=30)
        local -a packages=(fail2ban python3-systemd)
        if (( ${#firewall[@]} )); then packages+=(nftables); fi
        if ! "${apt[@]}" -s install --no-remove "${packages[@]}" >/dev/null 2>&1; then
            "${apt[@]}" update || return 1
        fi
        "${apt[@]}" install -y --no-install-recommends --no-remove "${packages[@]}" </dev/null
    else
        if command -v dnf >/dev/null; then manager=dnf
        elif command -v yum >/dev/null; then manager=yum
        else printf '缺少 apt-get、dnf 或 yum。\n' >&2; return 1; fi
        local -a packages=(fail2ban-server fail2ban-systemd)
        if (( ${#firewall[@]} )); then packages+=(nftables); fi
        # Use only repositories that the operator already trusts (e.g. EPEL).
        "$manager" -y --setopt=timeout=15 --setopt=retries=1 install "${packages[@]}" </dev/null
    fi
)

f2b_action() {
    local actions=$f2b_root/action.d
    if systemctl is-active --quiet firewalld.service; then
        [[ -f $actions/firewallcmd-rich-rules.conf ]] && firewall-cmd --state >/dev/null || return 1
        printf 'firewallcmd-rich-rules\n'
    elif command -v nft >/dev/null && nft list tables >/dev/null 2>&1 && [[ -f $actions/nftables-multiport.conf ]]; then
        printf 'nftables-multiport\n'
    elif command -v iptables >/dev/null && iptables -w 3 -S INPUT >/dev/null 2>&1 && [[ -f $actions/iptables-multiport.conf ]]; then
        printf 'iptables-multiport\n'
    else return 1; fi
}

f2b_verify() {
    local attempt action=$1 ports=$2
    for ((attempt=0; attempt<20; attempt++)); do
        if fail2ban-client status sshd >/dev/null 2>&1; then
            [[ $(fail2ban-client get sshd maxretry) == 5 && $(fail2ban-client get sshd findtime) == 600 && $(fail2ban-client get sshd bantime) == 600 ]] || return 1
            [[ $(fail2ban-client get sshd action "$action" port) == "$ports" ]] || return 1
            systemctl is-active --quiet "$f2b_unit" && systemctl is-enabled --quiet "$f2b_unit"
            return $?
        fi
        sleep 1
    done
    return 1
}

f2b_undo() {
    f2b_owned || fail '未找到未修改的 SSH-TG 防护配置，拒绝撤销外部规则。'
    f2b_pristine || fail '检测到其他 Fail2ban 配置，请手动检查；未更改。'
    if systemctl is-active --quiet "$f2b_unit"; then
        local status
        status=$(LC_ALL=C fail2ban-client status) || fail '无法检查运行中的 jail。'
        [[ $status =~ Jail[[:space:]]list:[[:space:]]+sshd[[:space:]]*$ ]] || fail '检测到其他 jail，未停止服务。'
        systemctl stop "$f2b_unit" || fail '无法停止受管服务。'
    fi
    systemctl disable "$f2b_unit" || fail '无法恢复原开机状态。'
    rm -f -- "$f2b_jail" "$f2b_stamp" || fail '无法移除受管文件。'
    printf '已撤销 SSH-TG 的 SSH 防护，保留系统软件包和原配置。\n'
}

# Run in a subshell with its own rollback; a package failure cannot undo a working Agent.
f2b_apply() (
    local ports action enabled tmp held=0 package=0 written=0
    local runtime=/run/systemd/system/$f2b_unit.d
    local hold=$runtime/99-ssh-tg-install.conf
    if [[ -e $f2b_stamp || -L $f2b_stamp || -e $f2b_jail || -L $f2b_jail ]]; then
        f2b_owned || fail '受管文件已变更或归属不明，未覆盖。'
        f2b_status || fail '已存在受管配置但服务异常，请先检查 fail2ban.service。'
        return 0
    fi
    if systemctl is-active --quiet "$f2b_unit"; then
        printf '已有 Fail2ban 服务，不接管、不重启。\n'
        f2b_status || fail '现有服务未启用 sshd，请检查原有策略。'
        return 0
    fi
    enabled=$(systemctl is-enabled "$f2b_unit" 2>/dev/null || :)
    case $enabled in ''|disabled|not-found) ;; *) fail '已有启用或屏蔽策略，保留现状。' ;; esac
    f2b_pristine || fail '检测到自定义 Fail2ban 配置，保留原策略。'
    ports=$(ssh_ports) || fail '无法可靠确认 SSH 端口，未更改防火墙。'
    tmp=$(mktemp -d /run/ssh-tg-guard.XXXXXXXX) || fail '无法创建防护暂存目录。'
    # ShellCheck 0.9 and newer versions use different codes for this EXIT-only callback.
    # shellcheck disable=SC2317,SC2329
    cleanup_guard() {
        local rc=$?
        trap - EXIT
        set +e
        if (( rc != 0 )); then
            if (( written )); then
                systemctl stop "$f2b_unit" 2>/dev/null
                rm -f -- "$f2b_jail" "$f2b_stamp"
            fi
            if (( package || written )); then systemctl disable "$f2b_unit" 2>/dev/null; fi
        fi
        if (( held )); then
            rm -f -- "$hold"
            rmdir -- "$runtime" 2>/dev/null || :
            systemctl daemon-reload
        fi
        rm -f -- "$tmp/jail" "$tmp/stamp"
        rmdir -- "$tmp"
        exit "$rc"
    }
    trap cleanup_guard EXIT
    trap 'exit 130' INT TERM
    if ! command -v fail2ban-client >/dev/null; then
        [[ ! -e $f2b_root && ! -e /run/systemd/system/$f2b_unit && ! -L /run/systemd/system/$f2b_unit ]] || fail '已有 Fail2ban 文件，未接管。'
        # Condition only this unit's first start while the package configures it.
        # A runtime mask would also prevent Debian from applying service presets.
        [[ ! -e $runtime && ! -L $runtime ]] || fail '已有运行时服务配置，未接管。'
        mkdir -m 0755 "$runtime" || fail '无法暂缓 Fail2ban 启动。'
        held=1
        (umask 022; printf '[Unit]\nConditionPathExists=!%s\n' "$tmp" > "$hold") || fail '无法写入临时启动条件。'
        systemctl daemon-reload || fail '无法加载临时启动条件。'
        package=1
        f2b_packages || fail '安装 Fail2ban 失败，请检查系统软件源（EL 系统通常需要 EPEL）。'
    elif [[ $mode != harden ]]; then
        fail '已有未运行的 Fail2ban，未自动启用；请先检查原配置，再按需使用 --harden。'
    fi
    f2b_pristine || fail '已有自定义 jail，未覆盖。'
    [[ -f $f2b_root/filter.d/sshd.conf ]] || fail '缺少 sshd 过滤器。'
    action=$(f2b_action) || fail '没有可用的防火墙动作，未启用防护。'
    printf '正在配置 SSH 防护：TCP %s，%s。\n' "$ports" "$action"
    printf '%s\n' '# Managed by SSH-TG Notify. Local changes prevent automatic removal.' \
        '[sshd]' 'enabled = true' 'backend = systemd' "port = $ports" 'protocol = tcp' \
        'filter = sshd[journalmatch="_SYSTEMD_UNIT=ssh.service + _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session + _COMM=sshd-auth"]' \
        'usedns = no' 'ignoreip = 127.0.0.1/8 ::1' 'maxretry = 5' 'findtime = 600' 'bantime = 600' \
        "banaction = $action" > "$tmp/jail" || fail '无法生成防护配置。'
    [[ -d $conf ]] || install -d -m 0755 "$conf" || fail '无法创建配置目录。'
    [[ -d $f2b_root/jail.d ]] || mkdir -m 0755 "$f2b_root/jail.d" || fail '无法创建 jail.d。'
    [[ ! -e $f2b_jail && ! -L $f2b_jail ]] || fail '同名配置已存在。'
    written=1
    install -o root -g root -m 0644 "$tmp/jail" "$f2b_jail" || fail '写入防护配置失败。'
    if command -v restorecon >/dev/null; then restorecon -- "$f2b_jail" || fail '无法恢复 SELinux 标签。'; fi
    fail2ban-client -t || fail 'Fail2ban 配置检查失败。'
    if (( held )); then
        rm -f -- "$hold" || fail '无法清理临时启动条件。'
        rmdir -- "$runtime" 2>/dev/null || :
        systemctl daemon-reload || fail '无法重新加载服务配置。'
        held=0
    fi
    systemctl enable "$f2b_unit" || fail '无法设置 Fail2ban 开机自启。'
    systemctl start "$f2b_unit" || fail 'Fail2ban 启动失败。'
    f2b_verify "$action" "$ports" || fail '未能确认 sshd 防护运行状态，撤回本次配置。'
    sha256sum "$f2b_jail" > "$tmp/stamp" || fail '无法核对防护配置。'
    install -o root -g root -m 0600 "$tmp/stamp" "$f2b_stamp" || fail '无法保存防护校验值。'
    printf 'Fail2ban sshd 已启动：同一 IP 在 10 分钟内累计 5 次认证失败，临时封禁 10 分钟。\n'
)

case $mode in
    harden) f2b_apply; exit $? ;;
    hardening-status) f2b_status; exit $? ;;
    undo-hardening) f2b_undo; exit $? ;;
esac
if [[ $mode != hub && $mode != agent || -e $conf/agent.json || -e $conf/hub.json ]]; then hardening=skip; fi
# END SSH protection
printf '[1/6] 检查系统环境\n'
bin=/usr/local/bin
units=/etc/systemd/system
state=/var/lib/ssh-tg-hub
queue=/var/lib/ssh-tg-agent/queue.json
downloads=/usr/local/share/ssh-tg
agent_archive=ssh-tg-agent-linux-$arch.tar.gz
old_config=/etc/ssh-tg-notify.json
hub=ssh-tg-hub
agent=ssh-tg-agent
old=ssh-tg-notify
if [[ $mode == setup-* ]]; then
    [[ -s $conf/hub.json && -x $bin/$hub && -f $units/$hub.service ]] || fail '请先安装 Rust 总控。'
    role=hub
elif [[ $mode == update || $mode == uninstall ]]; then
    [[ -s $conf/agent.json ]] || fail '未找到 Rust 分机配置。'
    role=agent
    [[ ! -s $conf/hub.json ]] || role=hub
else
    role=$mode
fi
[[ $role == hub || ! -f $units/$hub.service && ! -e $conf/hub.json ]] || fail '这里已有总控，请使用 --hub。'
[[ $role != hub || ! -s $conf/agent.json || -s $conf/hub.json ]] || fail '这里已有独立分机，请先备份并迁出原分机配置。'
if [[ -n $join ]]; then
    [[ $reset == 0 && ! -e $conf/agent.json && ! -e $queue ]] || fail '此机已有分机配置或队列，已保留原数据。若需换绑，请使用手动重新配置。'
    [[ ! -t 0 ]] || fail '请复制总控生成的完整安装命令。'
    IFS= read -r code || fail '缺少一次性配对码，请复制完整命令。'
    [[ $code =~ ^[a-f0-9]{64}$ ]] || fail '配对码格式错误，请复制完整命令。'
fi
services=("$agent")
if [[ $role == hub ]]; then services=("$hub" "$agent"); fi
if [[ $mode == setup-* ]]; then services=("$hub"); fi
if [[ $mode == uninstall ]]; then
    for name in "${services[@]}"; do
        [[ -f $units/$name.service ]] || continue
        systemctl stop "$name.service"
        systemctl disable "$name.service"
        rm -f -- "$units/$name.service" "$bin/$name"
    done
    if [[ $role == hub ]]; then rm -f -- "$downloads/$agent_archive"; fi
    systemctl daemon-reload
    printf '已卸载程序。保留 /etc/ssh-tg、数据库、队列和服务账户。\n'
    exit 0
fi
if [[ $mode != setup-* ]]; then
    command -v journalctl >/dev/null || fail '系统缺少 journalctl。'
    getent group systemd-journal >/dev/null || fail '系统缺少 systemd-journal 组。'
    for tool in tar gzip sha256sum install useradd nologin; do
        command -v "$tool" >/dev/null || fail "缺少系统命令：$tool"
    done
fi
if [[ $role == hub ]]; then
    [[ ! -L $conf/hub.json ]] || fail '主控配置不能是符号链接。'
    [[ ! -L $conf/admin.json ]] || fail '面板配置不能是符号链接。'
    [[ ! -L $conf/visitor.json ]] || fail '访客验证配置不能是符号链接。'
fi

# Stage on the binary filesystem, not a potentially noexec /tmp.
[[ -d $bin ]] || install -d -m 0755 "$bin"
install -d -m 0755 "$conf"
work=$(mktemp -d /usr/local/.ssh-tg-install.XXXXXXXX)
backup=
rollback=0
saved=()
active=()
enabled=()
tracked=("${services[@]}")
if [[ -f $units/$old.service ]]; then tracked+=("$old"); fi
restore_labels() {
    command -v restorecon >/dev/null || return 0
    local service file
    for service in "${services[@]}"; do
        for file in "$units/$service.service" "$bin/$service" "/var/lib/$service"; do
            if [[ -e $file ]]; then restorecon -- "$file"; fi
        done
    done
    for file in "$conf" "$conf"/*.json "$state"/hub.db* "$queue" "$downloads" "$downloads/$agent_archive"; do
        if [[ -e $file && ! -L $file ]]; then restorecon -- "$file"; fi
    done
}
save() {
    local path=$1
    if [[ -e $path || -L $path ]]; then
        mkdir -p -- "$backup${path%/*}"
        cp -a -- "$path" "$backup$path"
    fi
    saved+=("$path")
}
finish() {
    local rc=$? name path
    trap - EXIT
    set +eu
    if (( rollback )); then
        printf '安装未完成，正在恢复原文件和服务。备份：%s\n' "$backup" >&2
        for name in "${services[@]}"; do
            systemctl stop "$name.service" 2>/dev/null
            if [[ $mode != setup-* ]]; then systemctl disable "$name.service" 2>/dev/null; fi
        done
        for path in "${saved[@]}"; do
            if [[ -e $backup$path || -L $backup$path ]]; then
                cp -a --remove-destination -- "$backup$path" "$path" || printf '需手动恢复 %s\n' "$path" >&2
            else
                rm -f -- "$path"
            fi
        done
        restore_labels
        if [[ $mode != setup-* ]]; then
            systemctl daemon-reload
            for name in "${enabled[@]}"; do systemctl enable "$name.service"; done
        fi
        for name in "${active[@]}"; do systemctl start "$name.service"; done
    fi
    if [[ $work == /usr/local/.ssh-tg-install.???????? && -d $work && ! -L $work ]]; then
        rm -f -- "${work:?}"/*
        rmdir -- "$work"
    fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT TERM

input() { [[ -t 0 ]] || exec </dev/tty; }
panel_hint() {
    printf '面板已启用：请将 HTTPS 路径 / 和 /ui-api/ 反向代理到 127.0.0.1:8787，不要缓存。\n'
    printf '请在 Cloudflare Turnstile 中允许总控域名，登录校验 action 为 login。\n'
}
visitor_hint() {
    if [[ -s $conf/visitor.json || -s $conf/admin.json ]]; then
        printf '已配置私聊人机验证（tg_chat），绑定机器人后生效。请反代 HTTPS 根路径 /，保留 ?verify 查询参数，允许 GET 和 POST。\n'
    else
        printf '未配置 Turnstile，访客私聊暂停转发。仅设置私聊验证请运行 sudo bash install.sh --setup-visitor。\n'
    fi
}
setup_visitor() {
    local executable=$1 config=$2 site secret
    input
    IFS= read -r -p '访客验证 Turnstile Site Key: ' site
    IFS= read -rs -p '访客验证 Turnstile Secret Key（不回显）: ' secret
    printf '\n'
    printf '%s\n' "$site" "$secret" | "$executable" --config "$config" --visitor-config "$work/visitor.json" setup-visitor
}
setup_admin() {
    local executable=$1 config=$2 password repeat site secret otp
    input
    printf '面板使用密码、身份验证器动态口令和 Cloudflare Turnstile。请先准备站点密钥。\n'
    IFS= read -rs -p '新管理密码（12～128 个字符，不回显）: ' password
    printf '\n'
    IFS= read -rs -p '重复管理密码: ' repeat
    printf '\n'
    [[ $password == "$repeat" ]] || fail '两次密码不一致。'
    IFS= read -r -p 'Cloudflare Turnstile Site Key: ' site
    IFS= read -rs -p 'Cloudflare Turnstile Secret Key（不回显）: ' secret
    printf '\n'
    [[ -n $site && -n $secret && $site != "$secret" ]] || fail '请分别填写 Site Key 和 Secret Key。'
    # A private FIFO keeps the credentials out of argv, environment, and files.
    # The CLI owns the QR/OTP prompt. Stop the feeder on early validation failure.
    mkfifo -m 0600 "$work/admin.pipe"
    {
        printf '%s\n' "$password" "$repeat" "$site" "$secret"
        IFS= read -rs otp </dev/tty || exit 1
        printf '%s\n' "$otp"
    } > "$work/admin.pipe" &
    local feeder=$!
    unset password repeat secret
    if ! "$executable" --config "$config" --admin-config "$work/admin.json" setup-admin < "$work/admin.pipe"; then
        kill "$feeder" 2>/dev/null || :
        wait "$feeder" 2>/dev/null || :
        fail '面板初始化失败，原配置未更改。'
    fi
    wait "$feeder"
    printf '\n'
}
new_backup() {
    install -d -m 0700 /var/backups/ssh-tg
    backup=$(mktemp -d /var/backups/ssh-tg/"$(date +%Y%m%d-%H%M%S)".XXXXXXXX)
}
if [[ $mode == setup-* ]]; then
    "$bin/$hub" "$mode" --help >/dev/null || fail '请先升级总控。'
    if [[ $mode == setup-bot ]]; then
        file=hub.json
        input
        cp "$conf/$file" "$work/$file"
        "$bin/$hub" --config "$work/$file" setup-bot
        "$bin/$hub" --config "$work/$file" --db :memory: check
    elif [[ $mode == setup-admin ]]; then
        file=admin.json
        setup_admin "$bin/$hub" "$conf/hub.json"
    else
        file=visitor.json
        setup_visitor "$bin/$hub" "$conf/hub.json"
    fi
    new_backup
    save "$conf/$file"
    if systemctl is-active --quiet "$hub.service"; then active+=("$hub"); fi
    rollback=1
    install -o root -g "$hub" -m 0640 "$work/$file" "$conf/$file"
    restore_labels
    systemctl restart "$hub.service"
    sleep 2
    systemctl is-active --quiet "$hub.service" || fail '总控启动失败。'
    "$bin/$hub" status
    rollback=0
    printf '配置已更新；备份目录：%s\n' "$backup"
    if [[ $mode == setup-admin ]]; then panel_hint; fi
    visitor_hint
    exit 0
fi

printf '[2/6] 获取并校验发行包\n'
release_repo='__GITHUB_REPOSITORY__'
repo=${SSH_TG_REPO:-$release_repo}
source_dir=${SSH_TG_RELEASE_DIR:-}
script_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
if [[ -z $source_dir && $mode != update && -f $script_dir/SHA256SUMS && -f $script_dir/$agent_archive ]]; then
    source_dir=$script_dir
fi
if [[ -z $join && -z $source_dir ]]; then
    [[ $repo =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ ]] || fail '源码版请设置 SSH_TG_REPO=所有者/仓库名，或指定 SSH_TG_RELEASE_DIR。'
    command -v curl >/dev/null || fail '在线安装需要 curl 和 ca-certificates。'
    base="https://github.com/$repo/releases/latest/download"
    if [[ -n ${SSH_TG_VERSION:-} ]]; then
        [[ $SSH_TG_VERSION =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail '版本号格式应为 v1.0.0'
        base="https://github.com/$repo/releases/download/$SSH_TG_VERSION"
    fi
fi
fetch() {
    if [[ -n $source_dir ]]; then
        cp -- "$source_dir/$1" "$work/$1"
    elif [[ -n $join ]]; then
        local url="$join/api/v1/enroll?file=$1"
        if command -v curl >/dev/null; then
            curl -qfsS --proto '=https' --retry 2 --connect-timeout 15 --max-time 180 "$url" -o "$work/$1"
        else
            wget --max-redirect=0 -T 60 -t 3 -O "$work/$1" "$url"
        fi
    else
        curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 15 --max-time 180 "$base/$1" -o "$work/$1"
    fi
}
fetch SHA256SUMS
for name in "${services[@]}"; do
    asset=$name-linux-$arch.tar.gz
    fetch "$asset"
    expected=
    while read -r sum file; do
        if [[ $file == "$asset" || $file == "*$asset" ]]; then expected=$sum; break; fi
    done < "$work/SHA256SUMS"
    [[ $expected =~ ^[0-9a-f]{64}$ ]] || fail "缺少 $asset 校验值。"
    (cd "$work" && printf '%s  %s\n' "$expected" "$asset" | sha256sum -c -)
    tar -xOzf "$work/$asset" "$name" > "$work/$name"
    tar -xOzf "$work/$asset" "$name.service" > "$work/$name.service"
    chmod 0700 "$work/$name"
    "$work/$name" --version
    if ! id "$name" >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$(command -v nologin)" "$name"
    fi
    [[ $(id -u "$name") != 0 && $(id -gn "$name") == "$name" ]] || fail "服务账户冲突：$name"
    [[ ! -L /var/lib/$name ]] || fail "服务数据目录不能是符号链接：$name"
    install -d -o "$name" -g "$name" -m 0700 "/var/lib/$name"
done

printf '[3/6] 检查配置\n'
if [[ $role == hub ]]; then
    if [[ -s $conf/hub.json && $reset == 0 ]]; then
        cp "$conf/hub.json" "$work/hub.json"
    else
        input
        configure=(configure)
        if [[ -s $old_config && ! -e $conf/hub.json ]]; then
            configure+=(--legacy "$old_config")
            printf '发现 Python 配置，留空可沿用 Token、管理员 ID、Chat ID 和服务器名称。\n'
        fi
        printf '如需 Telegram 通知，请先向机器人发送 /start，确保没有其他总控或 Webhook。\n'
        read -r -p '总控域名（如 notify.example.com）: ' domain
        [[ $domain == *://* ]] || domain=https://$domain
        if [[ ${#configure[@]} == 1 ]]; then
            read -rs -p 'Telegram Bot Token（不回显，回车跳过，稍后用 --setup-bot 配置）: ' token
        else
            read -rs -p 'Telegram Bot Token（不回显，回车沿用旧配置）: ' token
        fi
        printf '\n'
        admin='' chat=''
        if [[ -n $token || ${#configure[@]} != 1 ]]; then
            read -r -p '管理员 Telegram 数字 ID: ' admin
            read -r -p 'SSH 通知 Chat ID（群 ID 保留负号）: ' chat
            if [[ -z $chat && ${#configure[@]} == 1 ]]; then chat=$admin; fi
        fi
        read -r -p '本机服务器名称（默认主机名，已登记名称请使用 node rename 修改）: ' server
        if [[ -z $server && ${#configure[@]} == 1 ]]; then server=$(uname -n); fi
        printf '%s\n' "$domain" "$token" "$admin" "$chat" "$server" | "$work/$hub" --config "$work/hub.json" "${configure[@]}"
        unset token
    fi
    if [[ $mode != update ]]; then
        "$work/$hub" --config "$work/hub.json" check --if-configured
    fi
    if [[ -f $conf/admin.json ]]; then
        cp "$conf/admin.json" "$work/admin.json"
    elif [[ $mode == hub && ! -e $conf/hub.json ]]; then
        read -r -p '启用公网管理面板（需要身份验证器和 Turnstile）？[y/N] ' choice
        if [[ $choice == [yY] || $choice == [yY][eE][sS] ]]; then
            setup_admin "$work/$hub" "$work/hub.json"
        elif [[ ! -e $conf/visitor.json ]]; then
            read -r -p '单独配置私聊 Turnstile（跳过则暂停访客转发）？[y/N] ' choice
            if [[ $choice == [yY] || $choice == [yY][eE][sS] ]]; then setup_visitor "$work/$hub" "$work/hub.json"; fi
        fi
    fi
elif [[ ! -s $conf/agent.json || $reset == 1 ]]; then
    if [[ -n $join ]]; then
        address=$join
    else
        input
        read -r -p '总控 HTTPS 地址: ' address
        [[ $address == *://* ]] || address=https://$address
        read -rs -p '一次性配对码（不回显）: ' code
        printf '\n'
    fi
    printf '%s\n' "$code" | "$work/$agent" --config "$work/agent.json" enroll --hub "$address"
    unset code
fi
if [[ ! -e $work/agent.json && -s $conf/agent.json ]]; then cp "$conf/agent.json" "$work/agent.json"; fi

printf '[4/6] 备份并切换服务\n'
new_backup
for name in "${tracked[@]}"; do
    if systemctl is-active --quiet "$name.service"; then active+=("$name"); fi
    if systemctl is-enabled --quiet "$name.service" 2>/dev/null; then enabled+=("$name"); fi
done
for name in "${services[@]}"; do
    save "$bin/$name"
    save "$units/$name.service"
done
save "$conf/agent.json"
if [[ $role == hub ]]; then
    save "$conf/hub.json"
    save "$conf/admin.json"
    save "$conf/visitor.json"
    [[ ! -L $downloads ]] || fail '分机发布目录不能是符号链接。'
    install -d -o root -g root -m 0755 "$downloads"
    save "$downloads/$agent_archive"
fi
rollback=1
for name in "${tracked[@]}"; do
    if [[ -e $units/$name.service ]]; then systemctl stop "$name.service"; fi
done
if [[ -e $units/$old.service ]]; then systemctl disable "$old.service"; fi
[[ ! -L $queue ]] || fail '分机队列不能是符号链接。'
save "$queue"
if [[ $role == hub ]]; then
    for suffix in '' -wal -shm; do
        [[ ! -L $state/hub.db$suffix ]] || fail '总控数据库不能是符号链接。'
        save "$state/hub.db$suffix"
    done
    db_args=(--config "$work/hub.json" --db "$state/hub.db")
    if [[ -s $state/hub.db ]]; then
        "$work/$hub" "${db_args[@]}" init
    else
        "$work/$hub" "${db_args[@]}" init --legacy-dir "$state"
    fi
    if [[ ! -e $work/agent.json ]]; then
        "$work/$hub" "${db_args[@]}" init-local --out "$work/agent.json"
    fi
    for file in "$state/hub.db" "$state/hub.db-wal" "$state/hub.db-shm"; do
        if [[ -e $file ]]; then chown "$hub:$hub" "$file"; chmod 0600 "$file"; fi
    done
    install -o root -g "$hub" -m 0640 "$work/hub.json" "$conf/hub.json"
    # Only the verified, public Agent release is served. Never publish a config directory.
    install -o root -g root -m 0644 "$work/$agent_archive" "$downloads/$agent_archive"
    if [[ -f $work/admin.json ]]; then
        install -o root -g "$hub" -m 0640 "$work/admin.json" "$conf/admin.json"
    fi
    if [[ -f $work/visitor.json ]]; then
        install -o root -g "$hub" -m 0640 "$work/visitor.json" "$conf/visitor.json"
    fi
fi
"$work/$agent" --config "$work/agent.json" check
if [[ $role == agent && $reset == 1 && -f $queue ]]; then rm -f -- "$queue"; fi
install -o root -g "$agent" -m 0640 "$work/agent.json" "$conf/agent.json"
for name in "${services[@]}"; do
    install -m 0755 "$work/$name" "$bin/$name"
    install -m 0644 "$work/$name.service" "$units/$name.service"
done
printf '[5/6] 启用 systemd 服务\n'
restore_labels
systemctl daemon-reload
for name in "${services[@]}"; do
    systemctl enable "$name.service"
    systemctl start "$name.service"
done
sleep 2
for name in "${services[@]}"; do
    systemctl is-active --quiet "$name.service" || fail "$name 启动失败，请查看 journalctl -u $name"
done
if [[ $role == hub ]]; then "$bin/$hub" status; fi
rollback=0
printf '[6/6] 安装完成，备份目录：%s\n' "$backup"
if [[ $hardening == auto ]]; then
    printf '检查 SSH Fail2ban 防护（不修改 SSH 配置）...\n'
    if ! f2b_apply; then
        printf '警告：未确认 SSH 防护已启用；通知服务仍在运行。解决上述问题后可单独执行 sudo bash install.sh --harden。\n' >&2
    fi
fi
if [[ $role == hub ]]; then
    printf '请配置 HTTPS 反向代理到 127.0.0.1:8787，再用 sudo %s/%s node add 名称 创建分机。\n' "$bin" "$hub"
    if [[ -s $conf/admin.json ]]; then panel_hint; else printf '面板未启用，稍后可运行 sudo bash install.sh --setup-admin。\n'; fi
    visitor_hint
fi
if [[ -f $old_config ]]; then
    printf '旧版服务已停止。旧配置仍留存；所有分机切换后请轮换旧 Bot Token 并清理旧配置。\n'
fi
printf '请保留当前连接，另开一个 SSH 连接验证通知。\n'
