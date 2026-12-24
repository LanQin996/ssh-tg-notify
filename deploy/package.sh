#!/usr/bin/env bash
# Package only known files; neither application state nor local config is bundled.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
release=target/x86_64-unknown-linux-musl/release
out=dist/rust
mkdir -p "$out"
for role in hub agent; do
    name=ssh-tg-$role
    extras=()
    limit=8388608
    if [[ $role == hub ]]; then extras=(nginx.conf Caddyfile); limit=15728640; fi
    test -s "$release/$name"
    size=$(wc -c < "$release/$name")
    (( size <= limit )) || { printf '%s 太大：%s 字节\n' "$name" "$size" >&2; exit 1; }
    printf '%s: %s bytes\n' "$name" "$size"
    archive="$out/$name-linux-x86_64.tar"
    tar -cf "$archive" --owner=0 --group=0 --numeric-owner --mode=0755 -C "$PWD/$release" "$name"
    tar -rf "$archive" --owner=0 --group=0 --numeric-owner --mode=0644 \
        -C "$PWD/deploy/systemd" "$name.service" \
        -C "$PWD/deploy" "${extras[@]}" -C "$PWD" LICENSE
    gzip -nf "$archive"
done
repo=${GITHUB_REPOSITORY:-__GITHUB_REPOSITORY__}
if [[ $repo != __GITHUB_REPOSITORY__ && ! $repo =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ ]]; then exit 2; fi
script=$(<install.sh)
printf '%s\n' "${script//__GITHUB_REPOSITORY__/$repo}" > "$out/install.sh"
bash -n "$out/install.sh"
(cd "$out" && sha256sum ssh-tg-{hub,agent}-linux-x86_64.tar.gz install.sh > SHA256SUMS && sha256sum -c SHA256SUMS)
tar -czf dist/ssh-tg-notify-linux-x86_64.tar.gz --owner=0 --group=0 --numeric-owner \
    --transform='s,^,ssh-tg-notify/,' README.md DOCKER.md LICENSE deploy/nginx.conf deploy/Caddyfile \
    -C "$PWD/$out" install.sh SHA256SUMS ssh-tg-{hub,agent}-linux-x86_64.tar.gz
