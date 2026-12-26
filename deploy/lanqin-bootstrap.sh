#!/usr/bin/env bash
# LanQin Node bootstrap, stable Linux x86_64 / ARM64. No executable is read from a mirror
# until its archive is verified against this pinned release key.
set +x
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset TAR_OPTIONS GZIP CURL_HOME CURL_CA_BUNDLE SSL_CERT_FILE SSL_CERT_DIR
fail() { printf 'LanQin: %s\n' "$1" >&2; exit 1; }
[[ $# == 6 ]] || fail '参数错误'
origin=$1 kind=$2 modules=$3 strategy=$4 mirror=$5 hardening=$6
valid_url() {
    [[ $1 =~ ^https://[a-zA-Z0-9._-]+(:[0-9]+)?(/[a-zA-Z0-9_~.-]+)*$ && $1 != */../* && $1 != */.. && $1 != */./* && $1 != */. ]]
}
if ! valid_url "$origin" || [[ ! $origin =~ ^https://[a-zA-Z0-9._-]+(:[0-9]+)?$ ]]; then
    fail '主控地址无效'
fi
[[ -z $mirror ]] || valid_url "$mirror" || fail '镜像地址无效'
case "$kind:$modules" in ssh:ssh|ssh:all|cert:cert|cert:all) ;; *) fail '组件选择无效' ;; esac
[[ $hardening == auto || $hardening == skip ]] || fail '防护参数无效'
case $(uname -sm) in
    'Linux x86_64') arch=x86_64 ;;
    'Linux aarch64'|'Linux arm64') arch=aarch64 ;;
    *) fail '需要 x86_64 或 ARM64 Linux' ;;
esac
if (( EUID != 0 )) || [[ ! -d /run/systemd/system ]]; then
    fail '需要 root 和 systemd'
fi
for cmd in curl openssl tar gzip sha256sum sort flock; do command -v "$cmd" >/dev/null || fail "缺少 $cmd"; done
IFS= read -r pair || fail '请复制完整安装命令'
if [[ -n $pair ]]; then
    if [[ $kind == ssh ]]; then [[ $pair =~ ^[0-9a-f]{64}$ ]] || fail 'SSH 配对码格式错误'
    else [[ $pair =~ ^[a-zA-Z0-9]{16,64}\.[a-zA-Z0-9]{16,64}$ ]] || fail '证书配对码格式错误'; fi
fi
exec </dev/tty
work=$(mktemp -d /var/tmp/lanqin-join.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd -- "$work"
key=/etc/lanqin-release.pem
pin=725b882cb66814f0973e0a89e86dd5700f427eb7bfb60a7bc09daf5c87e55342
check_key() {
    local sum
    sum=$(openssl pkey -pubin -in "$1" -outform DER | sha256sum) || return 1
    [[ ${sum%% *} == "$pin" ]]
}
printf '%s' 'MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAnmR2AqbjYAfEnMWHcQ/KgOf+99BUkNQWRJHKyCk3EkfCOGww/OVm95QQphE3S20dDOa5pAzg5pcUQ6cEmCRleLCiZTod86rTDm2RDSdlJpx7m+x6trApm54PBUDmQBWziTepIyYGajZUAPolV/1TAr1gvXE6lLMhYfOFYbrUuI021WjTvIKR44UUwAke8We7Xcsuborz70UL7dzWuj0xWDJHKxpKHVwDuPWXgbZ5LxS0C1M+e08iRaAXzRezHUQGWo3xea7ybB8prEGwn8vBoDYU9iAxvTWGVWRbuGPw4ayolldpD3xK1IoIiKJGNPXeKf8Wwc0UfUKOG9D4Hwwwt4fd9gDqrPqguN5vHbvumX/y1WeAhm2X5b+9ZG7LnMVKW5hTxLLOyRX8rEjMGtaGHxOTVDy3TOAflzdITf8tDM0VRjm0ht70Q+mk6bMZhhtzXr05GKyQ7gCSBgo1I/2YGU+mqawRMg9jIYVumISgkqLXiUQL4Q0aQCtIrp8ey/1rAgMBAAE=' | openssl base64 -d -A | openssl pkey -pubin -inform DER -out issuer.pem
check_key issuer.pem || fail '引导公钥校验失败'
if [[ -e $key || -L $key ]]; then
    [[ -f $key && ! -L $key && $(stat -c %u "$key") == 0 ]] || fail '已有公钥类型或属主异常'
    perm=$(stat -c %a "$key")
    (( (8#$perm & 022) == 0 )) || fail '已有公钥权限不安全'
    check_key "$key" || fail '已有公钥不同，不会覆盖'
fi
min=1.9.0
if [[ $arch == aarch64 ]]; then min=1.14.0; fi
old=/usr/local/lib/lanqin-node/release/version
if [[ -s $old ]]; then
    installed=$(<"$old")
    [[ $installed =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail '本机版本记录异常'
    if printf '%s\n' "$min" "$installed" | sort -V -C; then min=$installed; fi
fi
pkg=lanqin-node-linux-$arch.tar.gz
hint=lanqin-node-version.txt
base=("$origin/api/v1/node-files" "$mirror" 'https://github.com/LanQin996/ssh-tg-notify/releases/latest/download')
base+=("https://ghfast.top/${base[2]}")
labels=(hub cdn1 github ghfast)
case $strategy in
    auto|priority) ids=(0 1 2) ;;
    hub) ids=(0) ;;
    cdn1) [[ -n $mirror ]] || fail '未配置 CDN'; ids=(1) ;;
    github) ids=(2) ;;
    ghfast) ids=(3) ;;
    *) fail '下载策略无效' ;;
esac
download() (
    local i=$1 file=$2 limit=$3 timeout=$4 dest=$5 status
    local redirects=()
    if [[ $i == 2 ]]; then redirects=(-L --max-redirs 4); fi
    ulimit -f "$(( limit / 1024 + 1 ))"
    status=$(curl -qfsS --noproxy '*' --proto '=https' --proto-redir '=https' "${redirects[@]}" \
        --connect-timeout 4 --max-time "$timeout" --max-filesize "$limit" -w '%{http_code} %{time_total}' \
        -o "$dest" "${base[$i]}/$file" </dev/null) || return 1
    [[ $status == '200 '* && -s $dest && $(stat -c %s "$dest") -le $limit ]] || return 1
    printf '%s' "${status#* }"
)
probe() {
    local i=$1 latency v
    latency=$(download "$i" "$hint" 48 6 "hint.$i") || return 1
    v=$(<"hint.$i")
    [[ $v =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$ ]] || return 1
    printf '%s\n' "$min" "$v" | sort -V -C || return 1
    printf '%s: v%s (%ss)\n' "${labels[$i]}" "$v" "$latency" >&2
    if [[ $strategy != auto ]]; then latency=$i; fi
    printf '%s %s %s\n' "$v" "$latency" "$i" > "rank.$i"
}
for i in "${ids[@]}"; do
    [[ -n ${base[$i]} ]] || continue
    probe "$i" &
done
wait
try_source() {
    local i=$1 v=$2 actual
    printf '正在核验 %s 的 v%s 安装包…\n' "${labels[$i]}" "$v"
    if download "$i" "$pkg.sig" 16384 12 signature >/dev/null &&
        download "$i" "$pkg" 67108864 90 package >/dev/null &&
        openssl dgst -sha256 -verify issuer.pem -signature signature package &&
        tar -tzf package "ssh-tg-agent-linux-$arch.tar.gz" >/dev/null &&
        actual=$(tar -xOzf package "$hint") && [[ $actual == "$v" ]]; then
        return 0
    fi
    printf '来源 %s 下载或验签失败，已拒绝。\n' "${labels[$i]}" >&2
    return 1
}
choose() {
    local i v
    if compgen -G 'rank.*' >/dev/null; then
        sort -k1,1Vr -k2,2n -k3,3n rank.* > ranking || return 1
        while read -r v _ i; do
            if try_source "$i" "$v"; then return 0; fi
        done < ranking
    fi
    # A third-party mirror never participates in normal source selection.
    if [[ $strategy == auto || $strategy == priority ]]; then
        printf '常规源不可用，尝试 ghfast.top 公开发行包镜像…\n'
        probe 3 || return 1
        read -r v _ i < rank.3 || return 1
        try_source "$i" "$v" && return 0
    fi
    return 1
}
choose || fail '所有来源均失败，未安装'
tar --no-same-owner -xzf package
[[ -f node-install.sh && -f install.sh && -f lanqin-node ]] || fail '分机包内容不完整'
if [[ ! -e $key && ! -L $key ]]; then
    # noclobber plus a second check: never silently replace an installed trust root.
    (set -C; openssl pkey -pubin -in issuer.pem > "$key") || fail '无法保存独立公钥'
fi
check_key "$key" || fail '公钥发生变化'
printf '签名和版本验证通过。配对目标：%s（%s）\n' "$origin" "$kind"
printf '%s\n' "$pair" | bash ./node-install.sh --bootstrap "$origin" "$kind" "$modules" "$strategy" "$mirror" "$hardening"
unset pair
