#!/usr/bin/env bash
# Host-side Compose helper for the Hub only. Never reads the host journal,
# runs a privileged container, installs Docker on a node or touches sshd.
set +x
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
fail() { printf '错误：%s\n' "$*" >&2; exit 1; }
usage() {
    printf '%s\n' '用法：sudo bash docker-hub.sh [--start|--update|--status|--logs|--check|--stop]' \
        '      sudo bash docker-hub.sh --setup-bot|--setup-admin|--setup-visitor|--reconfigure' \
        '      sudo bash docker-hub.sh --migrate-systemd  # 旧版主控迁移，保留本机 Agent'
}
mode=${1:---start}
(( $# <= 1 )) || { usage; exit 2; }
case "$mode" in
    -h|--help) usage; exit 0 ;;
    --start|--update|--stop|--logs|--status|--check|--setup-bot|--setup-admin|--setup-visitor|--reconfigure|--migrate-systemd) ;;
    *) usage; exit 2 ;;
esac
case $(uname -sm) in
    'Linux x86_64') platform=linux/amd64 ;;
    'Linux aarch64'|'Linux arm64') platform=linux/arm64 ;;
    *) fail 'Docker 主控需要 x86_64 或 ARM64 Linux。' ;;
esac
(( EUID == 0 )) || fail '请用 sudo bash docker-hub.sh 运行。'
cd -P -- "$(dirname -- "$0")"
[[ $PWD != *:* && $PWD != *$'\n'* ]] || fail '解压路径请勿包含冒号或换行。'
command -v docker >/dev/null || fail '请先在主控安装 Docker Engine 与 Docker Compose v2。分机不需要 Docker。'
docker compose version >/dev/null || fail '缺少 docker compose 插件。'
compose_file=compose.yml
if [[ -f compose.yaml ]]; then
    [[ ! -f compose.yml ]] || fail '同时存在 compose.yaml 和 compose.yml，请只保留当前部署使用的一个。'
    compose_file=compose.yaml
fi
[[ -f $compose_file ]] || fail '未找到 compose.yml，请将它和 docker-hub.sh 放在同一目录。'
project=ssh-tg-notify
hub=ssh-tg-hub
bin=/usr/local/bin/$hub
unit=$hub.service
root=$PWD/runtime
config=$root/config
data=$root/data
compose() { docker compose -p "$project" -f "$PWD/$compose_file" "$@"; }
# Do not accidentally stop or replace another project installed in a different directory.
existing=$(compose ps -a -q hub)
if [[ -n $existing ]]; then
    original=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$existing")
    [[ $original == "$PWD" ]] || fail "请在原部署目录操作：$original"
fi
case $mode in
    --status) compose ps; compose exec -T hub "$bin" status; exit ;;
    --logs) compose logs --tail=80 -f hub; exit ;;
    --check) compose exec -T hub "$bin" check; exit ;;
esac
exec 9>/run/ssh-tg-installer.lock
flock -n 9 || fail '另一个安装任务正在运行。'
if [[ $mode == --stop ]]; then
    compose down
    printf '已停止主控，保留 runtime/ 下的配置和数据库。\n'
    exit 0
fi
if [[ ! -s $config/hub.json ]] && docker volume inspect "${project}_web-state" >/dev/null 2>&1; then
    fail '检测到独立 Web 数据卷，拒绝创建另一套主控。请使用 docker compose up -d 并在面板管理；更新前请先备份数据卷。'
fi
if [[ $mode == --migrate-systemd ]]; then
    [[ -d /run/systemd/system && -s /etc/ssh-tg/hub.json && -s /var/lib/$hub/hub.db ]] || fail '未检测到旧版 systemd 主控。'
    [[ -z $existing ]] || fail 'Docker 主控已存在，拒绝覆盖。'
    for f in "$config"/{hub,admin,visitor}.json "$data"/hub.db{,-shm,-wal}; do
        [[ ! -e $f ]] || fail 'Docker 主控已有数据，拒绝覆盖。'
    done
elif [[ -d /run/systemd/system ]] && { systemctl is-active --quiet "$unit" || systemctl is-enabled --quiet "$unit" 2>/dev/null; }; then
    fail '已有 systemd 主控，不能同时轮询同一机器人。请先使用 --migrate-systemd。'
fi

image=$(compose config --images)
[[ $(compose config --services) == hub && $image != *$'\n'* ]] || fail 'Compose 必须仅包含一个主控服务。'
[[ $image == ghcr.io/* || $image == "$hub:"* ]] || fail '请使用 GHCR 主控镜像或本地构建的主控镜像。'
archive=$hub-image.tar
matches_release() {
    local loaded
    loaded=$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null) || return 1
    [[ $loaded == "$expected" || $loaded == "$manifest" ]]
}
if [[ $image == ghcr.io/* ]]; then
    # Pull before configuration or downtime. All subsequent steps use this local copy.
    if [[ $mode == --start || $mode == --update || $mode == --migrate-systemd ]] || ! docker image inspect "$image" >/dev/null 2>&1; then
        printf '从 GHCR 拉取主控镜像：%s\n' "$image"
        compose pull hub || fail '拉取失败，未停止现有服务。请检查网络、镜像标签及 GHCR 包可见性；私有包请先用 sudo docker login ghcr.io 登录。'
    fi
elif [[ -f $archive ]]; then
    sha256sum -c SHA256SUMS || fail '发行包校验失败。请重新下载完整包。'
    expected=$(<IMAGE_ID)
    manifest=$(<MANIFEST_ID)
    [[ $expected =~ ^sha256:[0-9a-f]{64}$ && $manifest =~ ^sha256:[0-9a-f]{64}$ ]] || fail '镜像 ID 无效。'
    if ! matches_release; then
        docker load -i "$archive"
        matches_release || fail '加载后的镜像与发行包不匹配，未启动。'
    fi
elif [[ ! -f Dockerfile ]]; then
    fail '缺少主控镜像，请使用 Docker 离线整合包。'
fi
[[ $(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Config.User}}' "$image") == "$platform 10001:10001" ]] || fail '主控镜像缺失或平台不匹配。源码部署请先按文档构建。'

for dir in "$root" "$config" "$data" "$root/backups"; do
    [[ ! -L $dir && ( ! -e $dir || -d $dir ) ]] || fail "目录路径异常：$dir"
done
for f in "$config"/{hub,admin,visitor}.json "$data"/hub.db{,-shm,-wal}; do
    [[ ! -L $f && ( ! -e $f || -f $f ) ]] || fail "文件路径异常：$f"
done
install -d -m 0700 -o root -g root "$root" "$root/backups"
install -d -m 0750 -o root -g 10001 "$config"
install -d -m 0700 -o 10001 -g 10001 "$data"
for f in "$config"/{hub,admin,visitor}.json; do
    if [[ -f $f ]]; then chown root:10001 "$f"; chmod 0640 "$f"; fi
done
stage=$(mktemp -d "$root/.setup.XXXXXXXX")
chown 10001:10001 "$stage"
backup=''
old_active=0
old_enabled=0
old_image=''
rollback=0
started=0
saved=()
finish() {
    local rc=$? file tag
    trap - EXIT
    set +eu
    if (( rollback )); then
        printf '启动未完成，正在恢复此前的配置和服务。备份：%s\n' "$backup" >&2
        if (( started )); then compose down || { printf '容器未停止，请先检查，避免同时运行两个主控。\n' >&2; exit "$rc"; }; fi
        for file in "${saved[@]}"; do
            if [[ -f $backup/$file ]]; then
                cp -a --remove-destination -- "$backup/$file" "$root/$file"
            else
                rm -f -- "$root/$file"
            fi
        done
        if [[ -n $old_image ]]; then
            tag="$hub:restore-$(date +%s)"
            docker tag "$old_image" "$tag" && printf 'services:\n  hub:\n    image: %s\n' "$tag" > "$backup/restore.yaml" && \
                compose -f "$backup/restore.yaml" up -d --no-build --pull never
        fi
        if (( old_enabled )); then systemctl enable "$unit"; fi
        if (( old_active )); then systemctl start "$unit"; fi
    fi
    rm -f -- "$stage"/{hub,admin,visitor}.json
    rmdir -- "$stage"
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT TERM
save() {
    if [[ -f $root/$1 ]]; then cp -a -- "$root/$1" "$backup/$1"; fi
    saved+=("$1")
}
# The short-lived wizard has no network and cannot see the live DB. Neither the
# setup secrets nor the TOTP binding QR are sent through container logging.
wizard() {
    [[ -t 0 && -t 1 ]] || fail '初始化需要交互式终端。请直接在 SSH 终端运行部署脚本。'
    docker run --rm -it --pull never --read-only --network none --log-driver none \
        --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges:true \
        -v "$stage:/etc/ssh-tg:rw,Z" "$image" docker-setup "$1"
}
for name in hub admin visitor; do
    if [[ -s $config/$name.json ]]; then
        install -m 0600 -o 10001 -g 10001 "$config/$name.json" "$stage/$name.json"
    fi
done
if [[ $mode == --migrate-systemd ]]; then
    for name in hub admin visitor; do
        source_file=/etc/ssh-tg/$name.json
        [[ ! -L $source_file ]] || fail "不导入符号链接：$source_file"
        if [[ -s $source_file ]]; then install -m 0600 -o 10001 -g 10001 "$source_file" "$stage/$name.json"; fi
    done
elif [[ $mode == --start && ! -s $stage/hub.json ]]; then
    printf '首次初始化主控：请准备 HTTPS 域名。Telegram 可稍后运行 --setup-bot 配置。\n'
    wizard hub
    read -r -p '附加配置：1 管理面板和私聊验证，2 仅私聊验证，3 跳过（只用 CLI 管理）[1]：' choice
    case ${choice:-1} in
        1) wizard admin ;;
        2) wizard visitor ;;
        3) : ;;
        *) fail '请选择 1、2 或 3。' ;;
    esac
elif [[ ! -s $stage/hub.json ]]; then
    fail '请先运行 sudo bash docker-hub.sh 初始化。'
else
    case $mode in
        --setup-bot) wizard bot ;;
        --setup-admin) wizard admin ;;
        --setup-visitor) wizard visitor ;;
        --reconfigure) wizard hub ;;
    esac
fi
# Preflight the main configuration without contacting Telegram or writing live state.
docker run --rm --pull never --read-only --network none --log-driver none --cap-drop ALL \
    --security-opt no-new-privileges:true -v "$stage:/etc/ssh-tg:ro,Z" "$image" --db :memory: init

if [[ -n $existing && $(docker inspect -f '{{.State.Running}}' "$existing") == true ]]; then
    old_image=$(docker inspect -f '{{.Image}}' "$existing")
    if [[ $mode == --start && $old_image == "$(docker image inspect -f '{{.Id}}' "$image")" ]]; then
        compose exec -T hub "$bin" status
        exit 0
    fi
fi
backup=$(mktemp -d "$root/backups/$(date +%Y%m%d-%H%M%S).XXXXXXXX")
mkdir -m 0700 "$backup/config" "$backup/data"
for name in hub admin visitor; do save "config/$name.json"; done
rollback=1
if [[ $mode == --migrate-systemd ]]; then
    if systemctl is-enabled --quiet "$unit"; then old_enabled=1; fi
    if systemctl is-active --quiet "$unit"; then old_active=1; fi
    systemctl stop "$unit"
    if (( old_enabled )); then systemctl disable "$unit"; fi
elif [[ -n $old_image ]]; then
    compose stop hub
fi
# No writers are running while the SQLite main, WAL and SHM files are copied.
for suffix in '' -wal -shm; do
    file=hub.db$suffix
    save "data/$file"
    if [[ $mode == --migrate-systemd ]]; then
        src=/var/lib/$hub/$file
        [[ ! -L $src ]] || fail "不导入符号链接：$src"
        if [[ -f $src ]]; then install -m 0600 -o 10001 -g 10001 "$src" "$data/$file"; fi
    fi
    if [[ -e $data/$file ]]; then chown 10001:10001 "$data/$file"; chmod 0600 "$data/$file"; fi
done
for name in hub admin visitor; do
    if [[ -s $stage/$name.json ]]; then
        install -m 0640 -o root -g 10001 "$stage/$name.json" "$config/$name.json"
    fi
done
started=1
compose up -d --no-build --pull never --force-recreate --wait --wait-timeout 90 hub
compose exec -T hub "$bin" status
rollback=0
printf 'Docker 主控已就绪。反向代理上游：http://127.0.0.1:8787。配置和数据：%s\n' "$root"
printf '配置 Telegram：sudo bash docker-hub.sh --setup-bot；配置后测试：sudo bash docker-hub.sh --check\n'
if [[ $mode == --migrate-systemd ]]; then
    printf '已停用原 systemd 主控，保留宿主机 Agent、Fail2ban 和旧数据。请勿同时启动两个主控。\n'
else
    printf '分机无需 Docker。在面板添加分机，或运行 sudo docker compose exec -T hub %s node add 名称。\n' "$hub"
fi
