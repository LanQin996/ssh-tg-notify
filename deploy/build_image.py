#!/usr/bin/env python3
"""Build the offline Hub image: python3 deploy/build_image.py (Python 3.11+).

No Docker daemon, network, base image or host filesystem snapshot is needed.
The OCI layout and Docker save manifest share the same config and raw layer.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import tarfile
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
HUB = "ssh-tg-hub"
AGENT = "ssh-tg-agent"
IMAGE = f"{HUB}-image.tar"
ARCHES = {"x86_64": ("amd64", 62), "aarch64": ("arm64", 183)}
CREATED = "1970-01-01T00:00:00Z"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verified_package(directory, sums, filename):
    # sha256sum prefixes a binary filename with '*' and a text filename with ' '.
    hashes = [match[1] for line in sums if (match := re.fullmatch(
        r"([0-9a-f]{64}) [ *]" + re.escape(filename), line
    ))]
    data = (directory / filename).read_bytes()
    if hashes != [hashlib.sha256(data).hexdigest()]:
        raise ValueError(f"missing, duplicate or incorrect checksum: {filename}")
    return data


def check_executable(data, arch):
    """Accept static ELF64 executables, including static PIE produced by musl."""
    if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("invalid little-endian ELF64 Hub executable")
    kind, machine = struct.unpack_from("<HH", data, 16)
    offset, = struct.unpack_from("<Q", data, 32)
    size, count = struct.unpack_from("<HH", data, 54)
    if kind not in (2, 3) or machine != ARCHES[arch][1] or size != 56 or offset + count * size > len(data):
        raise ValueError(f"expected a {arch} executable with valid program headers")
    executable = False
    for i in range(count):
        segment, flags, start, length = struct.unpack_from("<IIQ16xQ", data, offset + i * size)
        if start + length > len(data):
            raise ValueError("truncated ELF segment")
        if segment == 1 and flags & 1 and length:  # executable PT_LOAD
            executable = True
        if segment == 3:  # PT_INTERP
            raise ValueError("dynamic ELF interpreter not available in scratch image")
        if segment == 2:  # static PIE can have PT_DYNAMIC, but never DT_NEEDED
            if length % 16 or any(tag == 1 for tag, _ in struct.iter_unpack(
                "<QQ", memoryview(data)[start:start + length]
            )):
                raise ValueError("invalid or dynamically linked Hub executable")
    if not executable:
        raise ValueError("missing executable ELF segment")


def read_assets(directory, arch):
    sums = (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    hub = verified_package(directory, sums, f"{HUB}-linux-{arch}.tar.gz")
    agent = verified_package(directory, sums, f"{AGENT}-linux-{arch}.tar.gz")
    # This archive is shipped verbatim. Keep its contents limited to the public release.
    with tarfile.open(fileobj=io.BytesIO(agent), mode="r:gz") as archive:
        entries = archive.getmembers()
        allowed = {AGENT, AGENT + ".service", "LICENSE"}
        if (len(entries) != len(allowed) or {e.name for e in entries} != allowed
                or any(not e.isfile() for e in entries)):
            raise ValueError("unexpected Agent package contents")
        if archive.getmember(AGENT).size > 8 << 20:
            raise ValueError("oversized Agent executable")
        check_executable(archive.extractfile(AGENT).read(), arch)
    with tarfile.open(fileobj=io.BytesIO(hub), mode="r:gz") as archive:
        assets = {}
        for name in (HUB, "LICENSE"):
            entries = [m for m in archive if m.name == name]
            if len(entries) != 1 or not entries[0].isfile() or not 0 < entries[0].size <= 16 << 20:
                raise ValueError(f"invalid or duplicate Hub package member: {name}")
            assets[name] = archive.extractfile(entries[0]).read()
    check_executable(assets[HUB], arch)
    return assets[HUB], agent, assets["LICENSE"]


def put(archive, name, data=None, mode=0o644, owner=0):
    # Never inherit host mtimes, file mode, account names, or PAX metadata.
    entry = tarfile.TarInfo(name)
    entry.uid = entry.gid = owner
    entry.mode = mode
    if data is None:
        entry.type = tarfile.DIRTYPE
        archive.addfile(entry)
    else:
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))


def make_layer(directory, arch):
    hub, agent, license_text = read_assets(directory, arch)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as layer:
        for name in ("etc", "usr", "usr/local", "usr/local/bin", "usr/local/share",
                     "usr/local/share/ssh-tg", "var", "var/lib"):
            put(layer, name, mode=0o755)
        put(layer, "etc/ssh-tg", mode=0o700, owner=10001)
        put(layer, "var/lib/ssh-tg-web", mode=0o700, owner=10001)
        put(layer, "var/lib/" + HUB, mode=0o700, owner=10001)
        put(layer, "usr/local/bin/" + HUB, hub, 0o755)
        put(layer, f"usr/local/share/ssh-tg/{AGENT}-linux-{arch}.tar.gz", agent)
        put(layer, "usr/local/share/ssh-tg/LICENSE", license_text)
        bundles = [f"lanqin-node-linux-{a}.tar.gz" for a in ARCHES]
        if any((directory / name).is_file() for name in bundles):
            sums = (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines()
            cache = "usr/local/share/lanqin-node"
            put(layer, cache, mode=0o755)
            files = ["lanqin-node-version.txt"]
            for bundle in bundles:
                if (directory / bundle).is_file():
                    files.append(bundle)
                    if (directory / (bundle + ".sig")).is_file():
                        files.append(bundle + ".sig")
            for filename in files:
                put(layer, cache + "/" + filename, verified_package(directory, sums, filename))
    return raw.getvalue()


def descriptor(media_type, data):
    return {"mediaType": media_type, "digest": digest(data), "size": len(data)}


def blob_path(desc):
    return "blobs/" + desc["digest"].replace(":", "/")


def build(root=ROOT, arch="x86_64", dist=None):
    dist = dist or root / "dist"
    platform = {"os": "linux", "architecture": ARCHES[arch][0]}
    with (root / "Cargo.toml").open("rb") as manifest:
        version = tomllib.load(manifest)["workspace"]["package"]["version"]
    if not re.fullmatch(r"[0-9A-Za-z_][0-9A-Za-z_.-]{0,127}", version):
        raise ValueError("workspace version cannot be used as a Docker tag")
    tag = f"{HUB}:{version}" if arch == "x86_64" else f"{HUB}:arm64-{version}"
    layer = make_layer(dist / "rust", arch)
    layer_desc = descriptor("application/vnd.oci.image.layer.v1.tar", layer)
    config = encode({
        **platform,
        "created": CREATED,
        "config": {
            "User": "10001:10001",
            "WorkingDir": "/var/lib/" + HUB,
            "Env": ["PATH=/usr/local/bin:/usr/bin:/bin"],
            "Entrypoint": ["/usr/local/bin/" + HUB],
            "Cmd": ["run", "--container"],
            "ExposedPorts": {"8787/tcp": {}},
            "Labels": {"org.opencontainers.image.version": version},
        },
        "history": [{"created": CREATED, "created_by": "COPY verified release assets"}],
        "rootfs": {"type": "layers", "diff_ids": [layer_desc["digest"]]},
    })
    config_desc = descriptor("application/vnd.oci.image.config.v1+json", config)
    manifest = encode({
        "schemaVersion": 2, "mediaType": MANIFEST,
        "config": config_desc, "layers": [layer_desc],
    })
    image_desc = descriptor(MANIFEST, manifest)
    index = encode({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            **image_desc, "platform": platform,
            "annotations": {
                "io.containerd.image.name": f"docker.io/library/{tag}",
                "org.opencontainers.image.ref.name": version,
            },
        }],
    })
    legacy = encode([{
        "Config": blob_path(config_desc), "RepoTags": [tag], "Layers": [blob_path(layer_desc)],
    }])
    output = dist / "docker"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as staging:
        temp = Path(staging)
        with tarfile.open(temp / IMAGE, "w", format=tarfile.USTAR_FORMAT) as tar:
            put(tar, "oci-layout", encode({"imageLayoutVersion": "1.0.0"}))
            put(tar, "index.json", index)
            put(tar, "manifest.json", legacy)
            put(tar, "blobs", mode=0o755)
            put(tar, "blobs/sha256", mode=0o755)
            put(tar, blob_path(image_desc), manifest)
            put(tar, blob_path(config_desc), config)
            put(tar, blob_path(layer_desc), layer)
        (temp / "IMAGE_ID").write_bytes((config_desc["digest"] + "\n").encode("ascii"))
        # Docker's classic image store reports the config digest. Containerd
        # reports the OCI manifest digest for the very same single-platform tar.
        (temp / "MANIFEST_ID").write_bytes((image_desc["digest"] + "\n").encode("ascii"))
        for filename in (IMAGE, "IMAGE_ID", "MANIFEST_ID"):
            (temp / filename).replace(output / filename)
    return tag, config_desc["digest"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--arch", choices=ARCHES, default="x86_64")
    parser.add_argument("--dist", type=Path)
    options = parser.parse_args()
    print(*build(arch=options.arch, dist=options.dist))
