# Optional source build: docker build --platform linux/amd64 -t ssh-tg-hub:local .
# The release bundle also includes an offline docker-load tar; it needs no build.
FROM node:24-bookworm-slim AS web
WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm AS build
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools \
    && rustup target add x86_64-unknown-linux-musl
COPY Cargo.toml Cargo.lock install.sh README.md DOCKER.md LICENSE ./
COPY crates/ ./crates/
COPY deploy/ ./deploy/
COPY --from=web /build/web/dist/index.html ./web/dist/index.html
RUN test "$(uname -m)" = x86_64 \
    && cargo build --workspace --locked --release --target x86_64-unknown-linux-musl \
    && bash deploy/package.sh \
    && install -d -o 10001 -g 10001 -m 0700 /image/var/lib/ssh-tg-web \
    && install -d -o 10001 -g 10001 -m 0700 /image/etc/ssh-tg /image/var/lib/ssh-tg-hub \
    && install -D -m 0755 target/x86_64-unknown-linux-musl/release/ssh-tg-hub /image/usr/local/bin/ssh-tg-hub \
    && install -D -m 0644 dist/rust/ssh-tg-agent-linux-x86_64.tar.gz /image/usr/local/share/ssh-tg/ssh-tg-agent-linux-x86_64.tar.gz \
    && install -d -m 0755 /image/usr/local/share/lanqin-node \
    && install -m 0644 dist/rust/lanqin-node-linux-x86_64.tar.gz dist/rust/lanqin-node-version.txt /image/usr/local/share/lanqin-node/ \
    && install -m 0644 LICENSE /image/usr/local/share/ssh-tg/LICENSE

FROM scratch
COPY --from=build /image/ /
ENV PATH=/usr/local/bin:/usr/bin:/bin
USER 10001:10001
WORKDIR /var/lib/ssh-tg-hub
EXPOSE 8787/tcp
ENTRYPOINT ["/usr/local/bin/ssh-tg-hub"]
CMD ["run", "--container"]
