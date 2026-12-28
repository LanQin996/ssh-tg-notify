"""Run the actual certificate upgrade fragment against a disposable filesystem."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "deploy/node-install.sh").read_text(encoding="utf-8")
UNITS = SOURCE.split("\nunits=(", 1)[1].split(")", 1)[0].split()
FRAGMENT = SOURCE[SOURCE.index("# Certificate package transaction."):]
FRAGMENT = FRAGMENT.replace("/etc/systemd/system", '"$PWD/system"').replace(
    "/usr/local/lib/lanqin-node", '"$PWD/cli"')
assert "/usr/" not in FRAGMENT and "/etc/" not in FRAGMENT
assert 'unit_dir="$PWD/system"' in FRAGMENT and 'cli_home="$PWD/cli"' in FRAGMENT
FRAGMENT = FRAGMENT.replace('"$helper" migrate', "mock_helper migrate")
FRAGMENT = FRAGMENT.replace('"$helper" sandbox-check', "mock_helper sandbox-check")

PRELUDE = r"""
set -euo pipefail
mode=--cert-update arch=x86_64 kind='' pair=''
base=$PWD/base agent=$PWD/bin/lanqin-cert-agent helper=$PWD/bin/lanqin-cert-helper
state=$PWD/state conf=$PWD/conf
active=(lanqin-cert.timer lanqin-cert-helper.socket lanqin-cert-recover.service)
flock() { [[ $CASE != lock ]]; }
install() { command cp -- "$7" "$8"; }
stat() { printf '0:0:644\n'; }
install_cli() { printf 'new' > "$cli_home/lanqin-node"; }
mock_helper() {
    printf 'helper %s\n' "$*" >> events
    [[ $1 != sandbox-check || $CASE != sandbox ]]
}
sync_certificate() { printf 'sync\n' >> events; [[ $CASE != sync ]]; }
systemctl() {
    printf '%s\n' "$*" >> events
    if [[ $CASE == paused && $1 == is-active ]]; then return 3; fi
    if [[ $CASE == timer-paused && $1 == is-active && $3 == lanqin-cert.timer ]]; then return 3; fi
    if [[ $CASE == reload-always-fails && $1 == daemon-reload ]]; then return 1; fi
    case $1 in
        show) if [[ $CASE == busy ]]; then printf 'activating\n'; else printf 'inactive\n'; fi ;;
        daemon-reload|start)
            if [[ $CASE == "$1" && ! -e injected ]]; then touch injected; return 1; fi ;;
    esac
}
"""


class Upgrade(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        for folder in ["system", "bin", "state", "conf", "base", "cli/release"]:
            (root / folder).mkdir(parents=True)
        self.files = [root / "cli/lanqin-node"]
        for unit in UNITS:
            shutil.copyfile(ROOT / "deploy/systemd" / unit, root / unit)
            self.files.append(root / "system" / unit)
        for name in ["lanqin-cert-agent", "lanqin-cert-helper"]:
            (root / name).write_bytes(b"new")
            self.files.append(root / "bin" / name)
        for file in self.files:
            file.write_bytes(b"old")
        drop = root / "system/lanqin-cert-helper@.service.d/90-local-dns.conf"
        drop.parent.mkdir()
        self.owned = [drop, root / "state/agent.json", root / "conf/sites.json"]
        for file in self.owned:
            file.write_bytes(b"keep")

    def upgrade(self, case="ok"):
        events = self.root / "events"
        events.write_bytes(b"")
        result = subprocess.run(
            ["bash", "-s"], cwd=self.root, env=dict(os.environ, CASE=case),
            input=(PRELUDE + "\nunits=(" + " ".join(UNITS) + ")\n" + FRAGMENT).encode(),
            capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode == 0, case in ("ok", "paused", "timer-paused"), result.stderr)
        for file in self.owned:
            self.assertEqual(file.read_bytes(), b"keep")
        snapshots = list((self.root / "base").glob(".upgrade.*"))
        self.assertEqual(len(snapshots), int(case == "reload-always-fails"))
        if snapshots:
            self.assertEqual((snapshots[0] / "lanqin-cert-helper").read_bytes(), b"old")
        return events.read_text().splitlines()

    def test_idempotent_migration_preserves_drop_ins(self):
        events = self.upgrade()
        self.assertLess(events.index("helper sandbox-check"), events.index("daemon-reload"))
        self.assertIn("daemon-reload", events)
        self.assertEqual(events[-2:], ["helper migrate", "sync"])
        for unit in UNITS:
            self.assertEqual((self.root / unit).read_bytes(), (self.root / "system" / unit).read_bytes())
        self.assertNotIn("daemon-reload", self.upgrade())
        self.assertEqual((self.root / "bin/lanqin-cert-helper").read_bytes(), b"new")

    def test_rollback_on_unit_reload_or_start_failure(self):
        for case in ("sandbox", "daemon-reload", "start"):
            (self.root / "injected").unlink(missing_ok=True)
            events = self.upgrade(case)
            self.assertNotIn("sync", events)
            self.assertNotIn("helper migrate", events)
            self.assertIn("start lanqin-cert.timer lanqin-cert-helper.socket", events)
            self.assertTrue(all(f.read_bytes() == b"old" for f in self.files))

    def test_no_interruption_or_automatic_recovery(self):
        for case in ("lock", "busy"):
            events = self.upgrade(case)
            self.assertNotIn("stop lanqin-cert.service", events)
            self.assertTrue(all(f.read_bytes() == b"old" for f in self.files))
        for marker in ("journal", "native-journal"):
            file = self.root / "base" / marker
            file.write_bytes(b"pending")
            events = self.upgrade()
            self.assertNotIn("helper migrate", events)
            self.assertFalse(any(s == "sync" or s.startswith("start ") for s in events))
            self.assertEqual(file.read_bytes(), b"pending")
            file.unlink()

    def test_sync_failure_is_after_commit(self):
        self.assertIn("sync", self.upgrade("sync"))
        self.assertEqual((self.root / "bin/lanqin-cert-helper").read_bytes(), b"new")

    def test_update_does_not_unpause_or_enable_units(self):
        for case in ("paused", "timer-paused"):
            events = self.upgrade(case)
            self.assertIn("helper migrate", events)
            self.assertNotIn("sync", events)
            self.assertFalse(any(s.startswith("enable ") for s in events))
            self.assertEqual([s for s in events if s.startswith("start ")],
                             [] if case == "paused" else ["start lanqin-cert-helper.socket"])

    def test_failed_recovery_preserves_snapshot_and_does_not_start_services(self):
        events = self.upgrade("reload-always-fails")
        self.assertEqual(events.count("daemon-reload"), 2)
        self.assertFalse(any(s.startswith("start ") for s in events))
        self.assertNotIn("sync", events)
        self.assertTrue(all(f.read_bytes() == b"old" for f in self.files))

    def test_writer_units_never_get_direct_dns(self):
        for unit in ("lanqin-cert-helper@.service", "lanqin-cert-native.service", "lanqin-cert-recover.service"):
            lines = (self.root / unit).read_text().splitlines()
            self.assertIn("IPAddressDeny=any", lines)
            self.assertEqual([x for x in lines if x.startswith("IPAddressAllow=")], ["IPAddressAllow=localhost"])
            for key in ("PrivateTmp", "ProtectHome", "NoNewPrivileges", "ProtectKernelTunables", "ProtectControlGroups"):
                self.assertIn(key + "=yes", lines)
            self.assertIn("ProtectSystem=strict", lines)


if __name__ == "__main__":
    unittest.main()
