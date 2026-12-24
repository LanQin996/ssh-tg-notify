#!/usr/bin/env bash
# Executed only from the independently signed, locally unpacked bundle.
set +x
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
[[ $EUID == 0 && $(uname -sm) == 'Linux x86_64' && -d /run/systemd/system ]]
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
    local home=/usr/local/lib/lanqin-node bin=/usr/local/bin pkg=lanqin-node-linux-x86_64.tar.gz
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
    --cli) install_cli; exit 0 ;;
    --cert|--both|--cert-update|--signed-ssh|--signed-ssh-update) install_cli ;;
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
    else
        printf '%s\n' '已有 SSH 分机，保留原凭据、队列与防护设置。'
    fi
    if [[ $mode == --signed-ssh ]]; then exit 0; fi
fi
units=(lanqin-cert.service lanqin-cert.timer lanqin-cert-helper.socket lanqin-cert-helper@.service lanqin-cert-recover.service)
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
    systemctl disable --now "${active[@]}"
    systemctl stop lanqin-cert.service
    "$helper" recover
    for unit in "${units[@]}"; do rm -f -- "/etc/systemd/system/$unit"; done
    rm -f -- "$helper" "$agent"
    systemctl daemon-reload
    printf '%s\n' '保留线上证书、恢复备份和本地身份。请在 DNS 面板撤销已停用的节点。'
    exit 0
fi
[[ -d /www/server/panel/vhost/cert && -x /www/server/nginx/sbin/nginx ]] || { printf '%s\n' '仅支持宝塔 Nginx 已启用 HTTPS 的站点。' >&2; exit 1; }
if ! id "$account" >/dev/null 2>&1; then useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$(command -v nologin)" "$account"; fi
IFS=: read -r _ _ account_uid _ _ account_home account_shell < <(getent passwd "$account")
[[ $account_uid != 0 && $account_home == /nonexistent && ${account_shell##*/} == nologin ]] || { printf '%s\n' '证书账户与现有用户冲突，停止安装。' >&2; exit 1; }
[[ $(id -u "$account") != 0 && $(id -Gn "$account") == "$account" && ! -L $conf && ! -L $base && ! -L $state ]]
install -d -o root -g root -m 0700 "$base" "$conf"
install -d -o "$account" -g "$account" -m 0700 "$state"
id -u "$account" > "$conf/uid"
if [[ $mode == --cert-update ]]; then [[ -s $conf/sites.json && -s $state/agent.json ]]; fi
if [[ $mode == --cert-repair ]]; then
    [[ -x $agent && -s $conf/sites.json && -f /etc/systemd/system/lanqin-cert.timer ]]
    read -rp 'LanQin-DNS HTTPS 地址: ' url
    read -rsp '证书节点一次性配对码: ' code
    printf '\n'
    # The agent atomically replaces its own identity only after a successful grant.
    printf '%s\n' "$code" | runuser -u "$account" -- "$agent" repair "$url"
    unset code
    printf '已保存新的配对身份，正在同步。\n'
    systemctl start lanqin-cert.service
    exit 0
fi
if [[ -f /etc/systemd/system/lanqin-cert.timer ]]; then
    systemctl stop lanqin-cert.timer lanqin-cert.service lanqin-cert-helper.socket
    "$helper" recover
fi
install -o root -g root -m 0755 ./lanqin-cert-agent ./lanqin-cert-helper /usr/local/bin/
install -o root -g root -m 0644 "${units[@]}" /etc/systemd/system/
systemctl daemon-reload
if [[ ! -s $conf/sites.json ]]; then "$helper" configure; fi
if [[ ! -s $state/agent.json ]]; then
    if [[ $kind == cert && -n ${pair:-} ]]; then
        url=$origin code=$pair
        unset pair
    else
        read -rp 'LanQin-DNS HTTPS 地址: ' url
        read -rsp '证书节点一次性配对码: ' code
        printf '\n'
    fi
    printf '%s\n' "$code" | runuser -u "$account" -- "$agent" enroll "$url"
    unset code
else
    printf '已有证书身份，保留原配对。换绑请使用 sudo lanqin-node cert repair。\n'
fi
systemctl enable "${active[@]}"
systemctl start lanqin-cert-helper.socket lanqin-cert.timer
systemctl start lanqin-cert.service
printf '%s\n' '证书模块已安装，请在 DNS 面板核对节点及授权站点。'
