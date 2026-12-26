"""Exercise the image builder entirely inside disposable release directories."""

import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
HUB = "ssh-tg-hub"
AGENT = "ssh-tg-agent"
HUB_ARCHIVE = HUB + "-linux-x86_64.tar.gz"
AGENT_ARCHIVE = AGENT + "-linux-x86_64.tar.gz"
PRIVATE = b"this-is-not-a-release-credential"


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def package(path, entries):
    with tarfile.open(path, "w:gz") as bundle:
        for name, body in entries:
            item = tarfile.TarInfo(name)
            item.size = len(body)
            bundle.addfile(item, io.BytesIO(body))


def elf(machine=62, segment=1):
    # Inert minimal ELF header + one program header; never executed.
    data = bytearray(120)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", data, 16, 3, machine, 1)
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HHH", data, 52, 64, 56, 1)
    struct.pack_into("<IIQ16xQ", data, 64, segment, 5, 0, len(data))
    return bytes(data)


class OfflineImage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.rust = self.root / "dist" / "rust"
        self.rust.mkdir(parents=True)
        self.output = self.root / "dist" / "docker"
        self.tar = self.output / (HUB + "-image.tar")
        self.image_id = self.output / "IMAGE_ID"
        self.manifest_id = self.output / "MANIFEST_ID"
        (self.root / "deploy").mkdir()
        shutil.copyfile(ROOT / "deploy/build_image.py", self.root / "deploy/build_image.py")
        self.set_version("1.5.0")
        (self.root / "admin.json").write_bytes(PRIVATE)
        (self.rust / "agent.json").write_bytes(PRIVATE)
        self.hub_entries = [(HUB, elf()), ("LICENSE", b"MIT"), ("hub.json", PRIVATE)]
        self.agent_entries = [(AGENT, elf()), (AGENT + ".service", b"unit"), ("LICENSE", b"MIT")]
        package(self.rust / HUB_ARCHIVE, self.hub_entries)
        package(self.rust / AGENT_ARCHIVE, self.agent_entries)
        self.sums = self.rust / "SHA256SUMS"
        self.write_sums()

    def set_version(self, version):
        (self.root / "Cargo.toml").write_text(
            f'[workspace.package]\nversion = "{version}"\n', encoding="utf-8"
        )

    def write_sums(self):
        self.sums.write_text("".join(
            f"{checksum((self.rust / name).read_bytes())} {marker}{name}\n"
            for name, marker in [(HUB_ARCHIVE, " "), (AGENT_ARCHIVE, "*")]
        ), encoding="ascii")

    def build(self, success=True, arch="x86_64"):
        result = subprocess.run(
            [sys.executable, "-I", "-B", "deploy/build_image.py", "--arch", arch],
            cwd=self.root, capture_output=True, timeout=30,
        )
        self.assertNotIn(PRIVATE, result.stdout + result.stderr)
        self.assertEqual(result.returncode == 0, success, result.stderr)

    def test_arm64_requires_matching_hub_and_agent_and_oci_platform(self):
        def arm_assets(agent_machine):
            hub = HUB_ARCHIVE.replace("x86_64", "aarch64")
            agent = AGENT_ARCHIVE.replace("x86_64", "aarch64")
            package(self.rust / hub, [(HUB, elf(machine=183)), ("LICENSE", b"MIT")])
            package(self.rust / agent, [(AGENT, elf(machine=agent_machine)), *self.agent_entries[1:]])
            self.sums.write_text("".join(
                f"{checksum((self.rust / name).read_bytes())}  {name}\n"
                for name in (hub, agent)), encoding="ascii")
        arm_assets(62)
        self.build(False, "aarch64")
        arm_assets(183)
        self.build(arch="aarch64")
        with tarfile.open(self.tar) as image:
            index = json.load(image.extractfile("index.json"))
            self.assertEqual(index["manifests"][0]["platform"], {"os": "linux", "architecture": "arm64"})
            legacy, = json.load(image.extractfile("manifest.json"))
            self.assertEqual(legacy["RepoTags"], ["ssh-tg-hub:arm64-1.5.0"])
            self.assertEqual(json.load(image.extractfile(legacy["Config"]))["architecture"], "arm64")
        self.build(False, "riscv64")

    def test_node_cache_includes_only_public_assets(self):
        pkg = 'lanqin-node-linux-x86_64.tar.gz'
        with self.sums.open('a', encoding='ascii') as out:
            arm = pkg.replace("x86_64", "aarch64")
            for name, data in [(pkg, b'test-bundle'), (pkg+'.sig', b'test-signature'), (arm,b'arm-bundle'),
                               (arm+'.sig',b'arm-signature'), ('lanqin-node-version.txt', b'1.8.0')]:
                (self.rust / name).write_bytes(data)
                out.write(f'{checksum(data)}  {name}\n')
        self.build()
        image = self.tar.read_bytes()
        self.assertIn(b'usr/local/share/lanqin-node/lanqin-node-linux-x86_64.tar.gz.sig', image)
        self.assertIn(b'usr/local/share/lanqin-node/lanqin-node-linux-aarch64.tar.gz.sig', image)
        self.assertNotIn(PRIVATE, image)
        (self.rust / pkg).write_bytes(b'changed')
        self.build(success=False)

    def test_oci_and_legacy_reference_one_private_static_filesystem(self):
        self.build()
        self.assertNotIn(PRIVATE, self.tar.read_bytes())
        with tarfile.open(self.tar, "r:") as outer:
            def read(name):
                return outer.extractfile(name).read()

            def blob(desc):
                content = read(desc["digest"].replace("sha256:", "blobs/sha256/"))
                self.assertEqual(desc["digest"], "sha256:" + checksum(content))
                self.assertEqual(desc["size"], len(content))
                return content

            self.assertEqual(json.loads(read("oci-layout")), {"imageLayoutVersion": "1.0.0"})
            index = json.loads(read("index.json"))
            self.assertEqual(index["schemaVersion"], 2)
            image, = index["manifests"]
            self.assertEqual(image["platform"], {"architecture": "amd64", "os": "linux"})
            self.assertEqual(image["annotations"]["io.containerd.image.name"],
                             "docker.io/library/" + HUB + ":1.5.0")
            manifest = json.loads(blob(image))
            self.assertEqual(self.manifest_id.read_text(encoding="ascii").strip(), image["digest"])
            self.assertEqual(manifest["mediaType"], "application/vnd.oci.image.manifest.v1+json")
            config_raw = blob(manifest["config"])
            config = json.loads(config_raw)
            self.assertEqual(self.image_id.read_bytes(), ("sha256:" + checksum(config_raw) + "\n").encode())
            layer_desc, = manifest["layers"]
            self.assertEqual(layer_desc["mediaType"], "application/vnd.oci.image.layer.v1.tar")
            layer = blob(layer_desc)
            self.assertEqual(config["rootfs"], {"type": "layers", "diff_ids": [layer_desc["digest"]]})
            self.assertEqual((config["os"], config["architecture"]), ("linux", "amd64"))
            settings = config["config"]
            self.assertEqual(settings["User"], "10001:10001")
            self.assertEqual(settings["WorkingDir"], "/var/lib/" + HUB)
            self.assertEqual(settings["Env"], ["PATH=/usr/local/bin:/usr/bin:/bin"])
            self.assertEqual(settings["Entrypoint"], ["/usr/local/bin/" + HUB])
            self.assertEqual(settings["Cmd"], ["run", "--container"])
            self.assertEqual(settings["ExposedPorts"], {"8787/tcp": {}})
            self.assertNotIn("Healthcheck", settings)
            legacy, = json.loads(read("manifest.json"))
            self.assertEqual(legacy["RepoTags"], [HUB + ":1.5.0"])
            self.assertEqual(read(legacy["Config"]), config_raw)
            self.assertEqual([read(name) for name in legacy["Layers"]], [layer])

        with tarfile.open(fileobj=io.BytesIO(layer), mode="r:") as fs:
            files = {
                "usr/local/bin/" + HUB: (0o755, elf()),
                "usr/local/share/ssh-tg/" + AGENT_ARCHIVE: (0o644, (self.rust / AGENT_ARCHIVE).read_bytes()),
                "usr/local/share/ssh-tg/LICENSE": (0o644, b"MIT"),
            }
            self.assertCountEqual([m.name for m in fs if not m.isdir()], files)
            for name, (mode, expected) in files.items():
                item = fs.getmember(name)
                self.assertTrue(item.isfile())
                self.assertEqual((item.mode, item.uid, item.gid), (mode, 0, 0))
                self.assertEqual(fs.extractfile(name).read(), expected)
            for directory in ("etc/ssh-tg", "var/lib/" + HUB):
                item = fs.getmember(directory)
                self.assertTrue(item.isdir())
                self.assertEqual((item.mode, item.uid, item.gid), (0o700, 10001, 10001))

    def test_reproducibility_and_workspace_tag(self):
        self.build()
        first = self.tar.read_bytes(), self.image_id.read_bytes()
        (self.rust / HUB_ARCHIVE).touch()
        self.build()
        self.assertEqual((self.tar.read_bytes(), self.image_id.read_bytes()), first)
        self.set_version("2.0.0-rc.1")
        self.build()
        with tarfile.open(self.tar) as archive:
            config, = json.load(archive.extractfile("manifest.json"))
            self.assertEqual(config["RepoTags"], [HUB + ":2.0.0-rc.1"])
        self.assertNotEqual(self.image_id.read_bytes(), first[1])

    def test_missing_duplicate_and_changed_assets_never_replace_good_output(self):
        self.build()
        original = self.tar.read_bytes(), self.image_id.read_bytes()
        for name in (HUB_ARCHIVE, AGENT_ARCHIVE):
            path = self.rust / name
            content = path.read_bytes()
            path.write_bytes(content + b"changed")
            self.build(False)
            path.write_bytes(content)
        sums = self.sums.read_bytes()
        for invalid in (b"", sums + sums):
            self.sums.write_bytes(invalid)
            self.build(False)
        self.assertEqual((self.tar.read_bytes(), self.image_id.read_bytes()), original)

    def test_rejects_wrong_arch_dynamic_or_unexpected_agent_contents(self):
        for invalid in (b"not an ELF", elf(machine=183), elf(segment=3)):
            package(self.rust / HUB_ARCHIVE, [(HUB, invalid), ("LICENSE", b"MIT")])
            self.write_sums()
            self.build(False)
        package(self.rust / HUB_ARCHIVE, self.hub_entries)
        package(self.rust / AGENT_ARCHIVE, self.agent_entries + [("agent.json", PRIVATE)])
        self.write_sums()
        self.build(False)
        self.assertFalse(self.tar.exists())
        self.assertFalse(self.manifest_id.exists())


if __name__ == "__main__":
    unittest.main()
