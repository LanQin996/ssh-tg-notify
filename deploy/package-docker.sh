#!/usr/bin/env bash
# Package a self-contained Docker Compose installation, using the two existing
# static artifacts. The Agent and native installer are never Docker-dependent.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
arch=${1:-$(uname -m)}
if [[ $arch == arm64 ]]; then arch=aarch64; fi
dest=${LANQIN_PACKAGE_DIR:-dist}
metadata=$("${PYTHON:-python3}" -B deploy/build_image.py --arch "$arch" --dist "$dest")
image=${metadata%% *}
[[ $image == ssh-tg-hub:* ]] || { printf 'Invalid offline image: %s\n' "$image" >&2; exit 1; }
out=$dest/docker
mkdir -p "$out/deploy"
# Keep the self-contained bundle offline, without duplicating the Compose service.
while IFS= read -r line; do
    case $line in
        '    image: '*) line="    image: $image" ;;
        '    pull_policy: '*) line='    pull_policy: never' ;;
    esac
    printf '%s\n' "$line"
done < compose.yml > "$out/compose.yaml"
cp docker-hub.sh README.md DOCKER.md CERTIFICATES.md CHANGELOG.md VERIFICATION.md LICENSE "$out/"
cp deploy/nginx.conf deploy/Caddyfile "$out/deploy/"
(
    cd "$out"
    sha256sum ssh-tg-hub-image.tar IMAGE_ID MANIFEST_ID compose.yaml docker-hub.sh > SHA256SUMS
    sha256sum -c SHA256SUMS
    tar -czf "../ssh-tg-notify-docker-$arch.tar.gz" --owner=0 --group=0 --numeric-owner \
        --transform='s,^,ssh-tg-docker/,' README.md DOCKER.md CERTIFICATES.md CHANGELOG.md VERIFICATION.md \
        LICENSE deploy/nginx.conf deploy/Caddyfile \
        docker-hub.sh compose.yaml SHA256SUMS IMAGE_ID MANIFEST_ID ssh-tg-hub-image.tar
)
sha256sum "$dest/ssh-tg-notify-docker-$arch.tar.gz"
