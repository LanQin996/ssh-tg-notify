#!/usr/bin/env bash
# Package only known files; neither application state nor local config is bundled.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
arch=${1:-$(uname -m)}
case "$arch" in
    x86_64) machine=3e00 ;;
    aarch64|arm64) arch=aarch64; machine=b700 ;;
    *) printf 'Unsupported architecture: %s\n' "$arch" >&2; exit 2 ;;
esac
release=target/$arch-unknown-linux-musl/release
for binary in ssh-tg-hub ssh-tg-agent lanqin-node lanqin-cert-agent lanqin-cert-helper; do
    [[ $(od -An -tx1 -j18 -N2 "$release/$binary" | tr -d ' \n') == "$machine" ]] || {
        printf '架构不匹配：%s (%s)\n' "$binary" "$arch" >&2; exit 1;
    }
done
dest=${LANQIN_PACKAGE_DIR:-dist}
out=$dest/rust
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
    archive="$out/$name-linux-$arch.tar"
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
(cd "$out" && sha256sum ssh-tg-{hub,agent}-linux-"$arch".tar.gz install.sh > SHA256SUMS && sha256sum -c SHA256SUMS)
cp "$release/lanqin-cert-agent" "$release/lanqin-cert-helper" deploy/node-install.sh deploy/systemd/lanqin-cert* "$out/"
cp "$release/lanqin-node" "$out/"
cp deploy/lanqin-bootstrap.sh "$out/"
version=$(cargo pkgid -p lanqin-node)
version=${version##*@}
version=${version##*#}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][a-zA-Z0-9.-]+)?$ ]] || exit 1
printf '%s\n' "$version" > "$out/lanqin-node-version.txt"
tar -czf "$out/lanqin-node-linux-$arch.tar.gz" --owner=0 --group=0 --numeric-owner -C "$out" \
    install.sh node-install.sh lanqin-node-version.txt lanqin-node lanqin-cert-agent lanqin-cert-helper lanqin-cert.service lanqin-cert.timer \
    lanqin-cert-helper.socket lanqin-cert-helper@.service lanqin-cert-recover.service lanqin-cert-native.service \
    "ssh-tg-agent-linux-$arch.tar.gz" SHA256SUMS
tar -czf "$dest/ssh-tg-notify-linux-$arch.tar.gz" --owner=0 --group=0 --numeric-owner \
    --transform='s,^,ssh-tg-notify/,' README.md DOCKER.md CERTIFICATES.md CHANGELOG.md VERIFICATION.md \
    LICENSE deploy/nginx.conf deploy/Caddyfile \
    -C "$PWD/$out" install.sh SHA256SUMS ssh-tg-{hub,agent}-linux-"$arch".tar.gz
(cd "$out" && sha256sum "lanqin-node-linux-$arch.tar.gz" lanqin-node-version.txt lanqin-bootstrap.sh >> SHA256SUMS)
