#!/usr/bin/env bash
# Executed only from the independently signed, locally unpacked bundle.
set +x
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
case $(uname -sm) in
    'Linux x86_64') arch=x86_64 ;;
    'Linux aarch64'|'Linux arm64') arch=aarch64 ;;
    *) printf '需要 x86_64 或 ARM64 Linux。\n' >&2; exit 1 ;;
esac
[[ $EUID == 0 && -d /run/systemd/system && -s ssh-tg-agent-linux-$arch.tar.gz ]]
exec 8>/run/lanqin-cert-installer.lock
flock -n 8 || exit 1
mode=$1
shift
pair='' origin='' kind='' strategy='' mirror=''
if [[ $mode == --bootstrap ]]; then
    [[ $# == 6 ]] || exit 2
    origin=$1 kind=$2 strategy=$4 mirror=$5
    case "$kind:$3" in
        ssh:ssh) mode=--signed-ssh ;;
        cert:cert) mode=--cert ;;
        ssh:all|cert:all) mode=--both ;;
        *) exit 2 ;;
    esac
    IFS= read -r pair
    exec </dev/tty
    if [[ $6 == skip ]]; then set -- --no-hardening; else set --; fi
fi

# Called only from the verified snapshot in install.sh or the local CLI. Never
# shadow a DNS installation or replace a foreign binary or symlink.
install_cli() {
    local home=/usr/local/lib/lanqin-node bin=/usr/local/bin pkg=lanqin-node-linux-$arch.tar.gz
    local entry target
    target=$home/lanqin-node
    [[ -f package && -f signature && -f lanqin-node && ! -L $home && ! -L $home/release ]] || return 1
    local version previous
    version=$(<lanqin-node-version.txt)
    [[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { printf '只接受正式版分机包。\n' >&2; return 1; }
    if [[ -f $home/release/version ]]; then
        previous=$(<"$home/release/version")
        printf '%s\n' "$previous" "$version" | sort -V -C || { printf '禁止分机降级。\n' >&2; return 1; }
    fi
    [[ -d $bin ]] || install -d -o root -g root -m 0755 "$bin"
    if [[ -e $bin/lanqin-node || -L $bin/lanqin-node ]]; then
        [[ $(readlink "$bin/lanqin-node") == "$target" ]] || { printf '%s\n' 'lanqin-node 已被其他程序占用。' >&2; return 1; }
    fi
    install -d -o root -g root -m 0755 "$home"
    install -d -o root -g root -m 0700 "$home/release"
    install -o root -g root -m 0600 package "$home/release/$pkg.new"
    install -o root -g root -m 0600 signature "$home/release/$pkg.sig.new"
    install -o root -g root -m 0600 lanqin-node-version.txt "$home/release/version.new"
    install -o root -g root -m 0755 lanqin-node "$target.new"
    mv -fT "$home/release/$pkg.new" "$home/release/$pkg"
    mv -fT "$home/release/$pkg.sig.new" "$home/release/$pkg.sig"
    mv -fT "$target.new" "$target"
    mv -fT "$home/release/version.new" "$home/release/version"
    if [[ ! -L $bin/lanqin-node ]]; then ln -s "$target" "$bin/lanqin-node"; fi
    entry=lanqin-node
    if [[ ! -e $bin/lanqin && ! -L $bin/lanqin ]] && ! command -v lanqin >/dev/null 2>&1; then
        ln -s "$target" "$bin/lanqin"
    fi
    if [[ -L $bin/lanqin && $(readlink "$bin/lanqin") == "$target" ]]; then entry=lanqin; fi
    printf '本机分机菜单：sudo %s（备用入口：sudo lanqin-node）\n' "$entry"
}
case $mode in
    --cert|--both|--cert-update)
        for tool in /usr/bin/systemd-run /usr/bin/env /usr/bin/timeout /usr/bin/true; do
            [[ -x $tool ]] || { printf '缺少隔离预检依赖：%s，未升级。\n' "$tool" >&2; exit 1; }
        done
        ;;
esac
case $mode in
    --cli) install_cli; exit 0 ;;
    --cert|--both|--signed-ssh|--signed-ssh-update) install_cli ;;
esac
if [[ -n $origin ]]; then
    cli=/usr/local/bin/lanqin-node
    "$cli" source add hub "$origin"
    if [[ -n $mirror ]]; then "$cli" source add cdn1 "$mirror"; fi
    "$cli" source set "$strategy"
fi
if [[ $mode == --signed-ssh-update ]]; then
    [[ -s /etc/ssh-tg/agent.json && ! -s /etc/ssh-tg/hub.json ]]
    SSH_TG_RELEASE_DIR=$PWD bash ./install.sh --update
    exit 0
fi
if [[ $mode == --both || $mode == --signed-ssh ]]; then
    if [[ ! -s /etc/ssh-tg/agent.json ]]; then
        if [[ $kind == ssh && -n $pair ]]; then
            # Pair with this Hub, but only install the SSH files in the signed bundle.
            printf '%s\n' "$pair" | SSH_TG_RELEASE_DIR=$PWD bash ./install.sh --join="$origin" "$@"
            unset pair
        else
            SSH_TG_RELEASE_DIR=$PWD bash ./install.sh --agent "$@"
        fi
    elif [[ ! -x /usr/local/bin/ssh-tg-agent || ! -f /etc/systemd/system/ssh-tg-agent.service ]]; then
        [[ ! -e /etc/ssh-tg/hub.json && ! -e /etc/systemd/system/ssh-tg-hub.service ]] || { printf '请使用原生 Hub 安装包修复同机分机。\n' >&2; exit 1; }
        printf '检测到保留的 SSH 身份，按原配置恢复监控程序和服务。\n'
        SSH_TG_RELEASE_DIR=$PWD bash ./install.sh --update
    else
        printf '%s\n' '已有 SSH 分机，保留原凭据、队列与防护设置。'
    fi
    if [[ $mode == --signed-ssh ]]; then exit 0; fi
fi
units=(lanqin-cert.service lanqin-cert.timer lanqin-cert-helper.socket lanqin-cert-helper@.service lanqin-cert-recover.service lanqin-cert-native.service)
active=(lanqin-cert.timer lanqin-cert-helper.socket lanqin-cert-recover.service)
helper=/usr/local/bin/lanqin-cert-helper
agent=/usr/local/bin/lanqin-cert-agent
conf=/etc/lanqin-cert
base=/var/lib/lanqin-helper
state=/var/lib/lanqin-cert
account=lanqin-cert
if [[ $mode == --cert-sites ]]; then
    "$helper" configure
    systemctl start lanqin-cert.service
    exit 0
fi
if [[ $mode == --cert-uninstall ]]; then
    check_transactions() {
        local marker
        for marker in "$base/journal" "$base/native-journal"; do
            if [[ -e $marker || -L $marker ]]; then
                printf '存在未完成的事务，已取消卸载。请先检查并恢复，勿删除 %s。\n' "$marker" >&2
                exit 1
            fi
        done
    }
    check_transactions
    systemctl disable --now "${active[@]}"
    systemctl stop lanqin-cert.service
    if [[ -f /etc/systemd/system/lanqin-cert-native.service ]]; then
        systemctl stop lanqin-cert-native.service
    fi
    check_transactions
    for unit in "${units[@]}"; do rm -f -- "/etc/systemd/system/$unit"; done
    rm -f -- "$helper" "$agent"
    systemctl daemon-reload
    printf '%s\n' '保留线上证书、恢复备份和本地身份。请在 DNS 面板撤销已停用的节点。'
    exit 0
fi
[[ -d /www/server/panel/vhost/cert && -x /www/server/nginx/sbin/nginx ]] || { printf '%s\n' '需要宝塔 Nginx 及其 vhost/cert 目录。' >&2; exit 1; }
if ! id "$account" >/dev/null 2>&1; then useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$(command -v nologin)" "$account"; fi
IFS=: read -r _ _ account_uid _ _ account_home account_shell < <(getent passwd "$account")
[[ $account_uid != 0 && $account_home == /nonexistent && ${account_shell##*/} == nologin ]] || { printf '%s\n' '证书账户与现有用户冲突，停止安装。' >&2; exit 1; }
[[ $(id -u "$account") != 0 && $(id -Gn "$account") == "$account" && ! -L $conf && ! -L $base && ! -L $state ]]
install -d -o root -g root -m 0700 "$base" "$conf"
install -d -o "$account" -g "$account" -m 0700 "$state"
if [[ ! -f $conf/uid || $(<"$conf/uid") != "$account_uid" ]]; then
    uid_tmp=$(mktemp "$conf/uid.XXXXXXXX")
    printf '%s\n' "$account_uid" > "$uid_tmp"
    mv -fT -- "$uid_tmp" "$conf/uid"
fi
if [[ $mode == --cert-update ]]; then [[ -s $conf/sites.json && -s $state/agent.json ]]; fi

# Generate the verifier locally. Only its hash is passed to the Hub, under the
# SSH service account. The raw verifier goes to the confirmed DNS origin only.
pair_via_ssh() {
    local proof hash discovery node dns answer operation=${1:-link}
    local -a request=(pair-request)
    case $operation in link|relink) ;; associate) request+=(--associate) ;; *) return 1 ;; esac
    proof=$(openssl rand -hex 32) || return 1
    hash=$(printf '%s' "$proof" | sha256sum) || return 1
    hash=${hash%% *}
    while ! discovery=$(printf '%s\n' "$hash" | runuser -u ssh-tg-agent -- /usr/local/bin/lanqin-node "${request[@]}"); do
        printf '请检查 SSH-TG「关联应用」的授权模式、分组和禁止名单。手动模式需先勾选本分机。\n'
        if [[ $operation == associate ]]; then return 1; fi
        printf '回车重试，m 手动配对，q 取消。\n'
        read -r answer || return 1
        case $answer in m|M) return 2 ;; '') continue ;; *) return 1 ;; esac
    done
    read -r node dns <<< "$discovery" || return 1
    [[ $node =~ ^[1-9][0-9]*$ && $dns =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?$ ]] || return 1
    if [[ $operation == associate ]]; then
        printf '将 SSH #%s 关联到现有 DNS 节点：%s。不更换凭据。核对地址后回车继续，其他键取消。\n' "$node" "$dns"
        read -r answer && [[ -z $answer ]] || return 1
        printf '请在 %s/#servers 核对分机 #%s、识别码 %s 和原证书节点，点击「确认关联」。\n' "$dns" "$node" "${hash:0:10}"
        printf '%s\n' "$proof" | runuser -u "$account" -- "$agent" associate "$dns" || return 1
        printf '已关联原证书节点，凭据和托管计划不变。\n'
        return 0
    fi
    printf 'SSH #%s 发现 DNS 主控：%s。请核对地址，回车继续，m 手动配对，q 取消。\n' "$node" "$dns"
    read -r answer || return 1
    case $answer in m|M) return 2 ;; ''|y|Y) ;; *) return 1 ;; esac
    printf '请在 %s/#servers 核对分机 #%s、识别码 %s，点击「一键配对」或「重新配对」。有效期 10 分钟，无需输入密钥。\n' "$dns" "$node" "${hash:0:10}"
    printf '%s\n' "$proof" | runuser -u "$account" -- "$agent" "$operation" "$dns" || return 1
    printf '证书节点已自动配对。\n'
}

ssh_pairing_available() {
    [[ -s /etc/ssh-tg/agent.json && ! -e /etc/ssh-tg/hub.json && -x /usr/local/bin/lanqin-node ]]
}

# Share discovery between first enrollment and explicit repair. Cancellation,
# timeout or rejection never fall through to a manual prompt or delete a file.
pair_certificate() {
    local operation=$1 linked=link result=0 code='' url='' answer
    if [[ $operation == repair ]]; then linked=relink; fi
    if [[ $kind == cert && -n ${pair:-} ]]; then
        url=$origin code=$pair
        unset pair
    elif ssh_pairing_available; then
        pair_via_ssh "$linked" || result=$?
        case $result in
            0) return 0 ;;
            2) ;; # The operator explicitly chose manual pairing.
            *) printf '自动配对未完成，不会删除原身份或自动改用手动配对。\n' >&2; return 1 ;;
        esac
    elif [[ $operation == repair || $mode == --cert-repair ]]; then
        printf '没有可用的独立 SSH 分机身份。也可在 DNS「服务器管理」复制带配对码的验签安装命令换绑。\n'
        read -rp '输入 m 手动配对，回车退出并保留原身份：' answer || return 1
        [[ $answer == m || $answer == M ]] || return 1
    fi
    if [[ -z $code ]]; then
        read -rp 'LanQin-DNS HTTPS 地址: ' url || return 1
        read -rsp '证书节点一次性配对码: ' code || return 1
        printf '\n'
    fi
    [[ -n $code && -n $url ]] || return 1
    printf '%s\n' "$code" | runuser -u "$account" -- "$agent" "$operation" "$url"
}

interactive_terminal() { [[ -t 0 ]]; }

sync_certificate() {
    local retained=$1 answer status
    local -a jobs=(lanqin-cert.service)
    if [[ -f /etc/systemd/system/lanqin-cert-native.service ]]; then jobs+=(lanqin-cert-native.service); fi
    if systemctl start "${jobs[@]}"; then return 0; fi
    status=$(systemctl show -p ExecMainStatus --value lanqin-cert.service) || status=''
    if [[ $status == 78 ]]; then
        printf '同步部分完成：存在受阻站点。请执行 sudo lanqin-node cert list；旧版 HTTPS 可通过 sudo lanqin-node cert auto 迁移，无需重新配对。\n' >&2
        return 1
    fi
    if [[ $status == 77 ]]; then
        printf '证书同步被拒绝（HTTP 401）。请核对 DNS 节点是否已撤销、反代是否转发 Authorization。\n' >&2
        if [[ $retained == yes ]] && interactive_terminal && ssh_pairing_available; then
            read -rp '是否通过已配对的 SSH 分机重新发现并配对 DNS？[y/N] ' answer || return 1
            if [[ $answer == y || $answer == Y ]]; then
                pair_certificate repair || return 1
                printf '已保存新的配对身份，正在同步。\n'
                if systemctl start "${jobs[@]}"; then return 0; fi
            fi
        fi
    fi
    printf '证书同步未完成。请运行 sudo lanqin-node logs cert -n 40 检查原因，不要直接删除配对文件。\n' >&2
    return 1
}

if [[ $mode == --cert-repair ]]; then
    [[ -x $agent && -s $conf/sites.json && -f /etc/systemd/system/lanqin-cert.timer ]] || {
        printf '证书组件或站点授权不完整，请先执行 sudo lanqin-node components repair cert。\n' >&2
        exit 1
    }
    if [[ -e $state/agent.json ]]; then pair_certificate repair; else pair_certificate enroll; fi
    printf '已保存新的配对身份，正在同步。\n'
    sync_certificate no
    exit 0
fi
if [[ $mode == --cert-associate ]]; then
    if ! ssh_pairing_available || [[ ! -x $agent || ! -s $state/agent.json ]]; then
        printf '请先接入 SSH 和证书组件。\n' >&2
        exit 1
    fi
    pair_via_ssh associate
    exit 0
fi
# Certificate package transaction. Never snapshot orders, keys, grants or
# administrator drop-ins. Stop admission, not an in-flight service.
unit_dir=/etc/systemd/system
timer=lanqin-cert.timer
socket=lanqin-cert-helper.socket
restart=() targets=()
backup='' staged='' changed=no timer_running=no start_attempted=no

restore_upgrade() {
    local status=$? file failed=no restore
    trap - EXIT
    set +e
    if [[ -n $staged ]]; then rm -f -- "$staged"; fi
    if [[ $changed == yes ]]; then
        if [[ $start_attempted == yes ]]; then
            systemctl stop "${restart[@]}" >/dev/null 2>&1 || failed=yes
        fi
        for file in "${targets[@]}"; do
            if [[ -f $backup/${file##*/} ]]; then
                restore=$(mktemp "$file.restore.XXXXXXXX") || { failed=yes; continue; }
                if ! cp -a -- "$backup/${file##*/}" "$restore" || ! mv -fT -- "$restore" "$file"; then
                    rm -f -- "$restore"
                    failed=yes
                fi
            else
                rm -f -- "$file" || failed=yes
            fi
        done
        systemctl daemon-reload || failed=yes
    fi
    if [[ $failed == no ]] && (( ${#restart[@]} )); then
        systemctl start "${restart[@]}" || failed=yes
    fi
    if [[ $failed == yes ]]; then
        printf '升级回退未完成，请人工核对程序与服务，保留快照：%s\n' "$backup" >&2
    elif [[ -n $backup ]]; then
        rm -rf -- "$backup"
        printf '证书组件升级未完成，已恢复原程序与服务状态。\n' >&2
    fi
    exit "$status"
}

commit_upgrade() {
    trap - EXIT
    exec 9>&-
    rm -rf -- "$backup"
}

replace_component() {
    local source=$1 dest=$2 perm=$3
    staged=$(mktemp "$dest.XXXXXXXX")
    install -o root -g root -m "$perm" "$source" "$staged"
    mv -fT -- "$staged" "$dest"
    staged=''
}

exec 9>>"$base/lock"
flock -n 9 || { printf '证书事务正在运行，请稍后重试升级。\n' >&2; exit 1; }
if [[ $mode == --cert-update ]]; then
    [[ -s $conf/sites.json && -s $state/agent.json ]] || { printf '升级前授权或身份已变化，已停止。\n' >&2; exit 1; }
fi
trap restore_upgrade EXIT
for unit in "$timer" "$socket"; do
    if systemctl is-active --quiet "$unit"; then
        restart+=("$unit")
        if [[ $unit == "$timer" ]]; then timer_running=yes; fi
    fi
done
if [[ $timer_running == yes ]]; then systemctl stop "$timer"; fi
for unit in lanqin-cert.service lanqin-cert-native.service lanqin-cert-recover.service; do
    if [[ -f $unit_dir/$unit ]]; then
        state_now=$(systemctl show -p ActiveState --value "$unit")
        case $state_now in
            inactive|failed) ;;
            *) printf '%s 正在运行，未中断任务，请稍后重试。\n' "$unit" >&2; exit 1 ;;
        esac
    fi
done
if systemctl is-active --quiet "$socket"; then systemctl stop "$socket"; fi
backup=$(mktemp -d "$base/.upgrade.XXXXXXXX")
targets=("$agent" "$helper" "${units[@]/#/$unit_dir/}")
if [[ $mode == --cert-update ]]; then
    cli_home=/usr/local/lib/lanqin-node
    pkg=$cli_home/release/lanqin-node-linux-$arch.tar.gz
    [[ ! -L $cli_home && ! -L $cli_home/release ]]
    targets+=("$cli_home/lanqin-node" "$pkg" "$pkg.sig" "$cli_home/release/version")
fi
for file in "${targets[@]}"; do
    [[ ! -L $file && ( ! -e $file || -f $file ) ]] || exit 1
    if [[ -e $file ]]; then cp -a -- "$file" "$backup/"; fi
done
changed=yes
if [[ $mode == --cert-update ]]; then install_cli; fi
replace_component ./lanqin-cert-agent "$agent" 0755
replace_component ./lanqin-cert-helper "$helper" 0755
# Test the newly installed signed binary before committing the upgrade.
# This operation never acquires the lock on fd 9 or loads a live vhost.
"$helper" sandbox-check
reload_units=no
for unit in "${units[@]}"; do
    dest=$unit_dir/$unit
    if ! cmp -s "$unit" "$dest" || [[ $(stat -c '%u:%g:%a' "$dest") != 0:0:644 ]]; then
        replace_component "$unit" "$dest" 0644
        reload_units=yes
    fi
done
if [[ $reload_units == yes ]]; then systemctl daemon-reload; fi
if [[ -e $unit_dir/lanqin-cert-helper@.service.d/90-local-dns.conf ]]; then
    printf '已保留本机 90-local-dns.conf；新版本不需要 Helper 直连 DNS，请核验后撤销临时放行并 daemon-reload。\n' >&2
fi
if [[ -e $base/journal || -L $base/journal ]]; then
    # Leave recovery to the isolated unit, never run the installer as a
    # substitute for the recovery sandbox or trigger a new order on upgrade.
    printf '%s\n' '证书程序已更新，发现遗留事务，未启动定时器、未执行恢复或同步。' >&2
    printf '%s\n' '请保留 journal 与备份，先运行 sudo lanqin-node cert preflight。确认后执行 sudo lanqin-node cert recover。' >&2
    printf '%s\n' '恢复并核对成功后，请启动 lanqin-cert-helper.socket 和 lanqin-cert.timer。' >&2
    commit_upgrade
    exit 0
fi
if [[ -e $base/native-journal || -L $base/native-journal ]]; then
    printf '%s\n' '宝塔原生切换中断，已保留备份，未启动同步。请执行 sudo lanqin-node cert authorize 核对恢复，再启动证书套接字和定时器。' >&2
    commit_upgrade
    exit 0
fi
if [[ $mode == --cert-update ]]; then
    # Upgrading must not enable a disabled timer, unpause a maintenance
    # window or start interactive configuration under the deployment lock.
    if (( ${#restart[@]} )); then
        start_attempted=yes
        systemctl start "${restart[@]}"
    fi
    commit_upgrade
    if ! "$helper" migrate; then
        printf '升级后站点检查未全部通过，请执行 sudo lanqin-node cert list 核对。\n' >&2
    fi
    if [[ $timer_running == no ]]; then
        printf '证书组件已升级；保留原定时器暂停状态，未触发同步。\n'
        exit 0
    fi
    sync_certificate yes
    printf '证书组件已升级，已按原配对同步。\n'
    exit 0
fi
# Interactive setup itself acquires the same deployment lock.
commit_upgrade
if [[ ! -s $conf/sites.json ]]; then "$helper" configure; fi

retained=no
if [[ ! -e $state/agent.json ]]; then
    pair_certificate enroll
elif [[ $kind == cert && -n ${pair:-} ]]; then
    printf '已有证书身份。本次安装命令包含 %s 的新配对授权。\n' "$origin"
    read -rp '使用本次授权换绑？旧节点需在原主控撤销。[y/N] ' replace || replace=n
    if [[ $replace == y || $replace == Y ]]; then
        if ! pair_certificate repair; then
            printf '换绑未完成，恢复原证书组件的定时器和套接字。\n' >&2
            systemctl start lanqin-cert-helper.socket lanqin-cert.timer
            exit 1
        fi
    else
        printf '保留原配对，未使用本次授权。\n'
    fi
else
    retained=yes
    printf '已有证书身份，先按原配对同步。\n'
fi
unset pair
systemctl enable "${active[@]}"
systemctl start lanqin-cert-helper.socket lanqin-cert.timer
# A controller outage or a rejected order is a sync failure, not a reason
# to downgrade a running binary after deployment may have started.
sync_certificate "$retained"
printf '%s\n' '证书模块已安装，请在 DNS 面板核对节点及授权站点。'
