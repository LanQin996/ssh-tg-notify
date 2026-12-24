"""Hermetic SSH protection tests. No real package, service or firewall commands."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


SOURCE = (Path(__file__).resolve().parents[1] / "install.sh").read_text(encoding="utf-8")
FRAGMENT = SOURCE.split("# BEGIN SSH protection.", 1)[1].split("\n", 1)[1].split("# END SSH protection", 1)[0]
FRAGMENT = FRAGMENT.replace("/etc/fail2ban", '"$PWD/etc/fail2ban"').replace("/run/", '"$PWD/run"/')
# All paths resolve within TemporaryDirectory. Reject unexpected absolute paths
# before passing the fragment to the child shell, even on a root CI runner.
assert 'f2b_root="$PWD/etc/fail2ban"' in FRAGMENT
assert 'mktemp -d "$PWD/run"/' in FRAGMENT

MOCKS = r'''
set -euo pipefail
unset SSH_CONNECTION
conf=$PWD/conf
mode=$1
hardening=auto
mkdir -p run/systemd/system conf
guard=run/systemd/system/fail2ban.service.d/99-ssh-tg-install.conf
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
command() {
    if [[ $1 == -v ]]; then
        case $2 in
            apt-get|dnf|yum) [[ $2 == "$MANAGER" ]]; return ;;
            fail2ban-client) [[ -e installed ]]; return ;;
            nft|iptables|firewall-cmd) [[ $2 == "$BACKEND" ]]; return ;;
            restorecon) return 1 ;;
        esac
    fi
    builtin command "$@"
}
sshd() { [[ $1 == -T ]] && printf '%s\n' "$PORTS"; }
# No real service or firewall commands are run, even if installed locally.
nft() { [[ $BACKEND == nft ]]; }
iptables() { [[ $BACKEND == iptables ]]; }
firewall-cmd() { [[ $BACKEND == firewall-cmd ]]; }
sleep() { :; }
install() {
    if [[ $1 == -d ]]; then mkdir -p "${!#}"; return; fi
    while [[ $1 == -* ]]; do shift 2; done
    [[ $1 == "$PWD/run/"* && $2 == "$PWD/"* ]] || fail 'write outside fixture'
    cp -- "$1" "$2"
}
package() {
    printf '%s %s\n' "$MANAGER" "$*" >> calls
    [[ -s $guard && $(<"$guard") == *'ConditionPathExists=!'* ]] || fail 'package auto-start was not prevented'
    [[ $FAIL_AT != package ]] || return 2
    [[ " $* " != *' -s '* ]] || return 0
    mkdir -p etc/fail2ban/{filter,jail,action}.d
    touch installed etc/fail2ban/filter.d/sshd.conf etc/fail2ban/action.d/{nftables-multiport,iptables-multiport,firewallcmd-rich-rules}.conf
    printf '[sshd]\nenabled = true\n' > etc/fail2ban/jail.d/defaults-debian.conf
}
apt-get() { package "$@"; }
dnf() { package "$@"; }
yum() { package "$@"; }
systemctl() {
    case "$1" in
        is-active)
            case "${!#}" in
                ssh.socket) [[ -n $SOCKET ]] ;;
                sshd.socket) return 1 ;;
                firewalld.service) [[ $BACKEND == firewall-cmd ]] ;;
                fail2ban.service) [[ -e active ]] ;;
                *) fail 'unexpected service lookup' ;;
            esac ;;
        show) printf '%s\n' "$SOCKET" ;;
        daemon-reload) : ;;
        is-enabled)
            if [[ -e masked ]]; then printf 'masked\n'; return 1; fi
            if [[ -e enabled ]]; then printf 'enabled\n'; else printf 'disabled\n'; return 1; fi ;;
        *)
            [[ ${!#} == fail2ban.service ]] || fail 'attempt to change unrelated service'
            printf 'systemctl %s\n' "$*" >> calls
            case $1 in
                enable) touch enabled ;;
                disable) rm -f enabled ;;
                start) [[ ! -e $guard && ! -e masked && -e validated && $FAIL_AT != start ]] && touch active ;;
                stop) rm -f active ;;
                *) fail 'unexpected systemctl action' ;;
            esac ;;
    esac
}
fail2ban-client() {
    case $1 in
        -t) [[ $FAIL_AT != validate ]] && touch validated ;;
        status) [[ -f active ]] || return 1; printf 'Status\n   Jail list: %s\n' "$JAILS" ;;
        get)
            case $3 in
                maxretry) if [[ $FAIL_AT == verify ]]; then printf '20\n'; else printf '5\n'; fi ;;
                findtime|bantime) printf '600\n' ;;
                action)
                    if [[ $FAIL_AT == port ]]; then printf '9999\n'; return; fi
                    while IFS= read -r line; do
                        if [[ $line == 'port = '* ]]; then printf '%s\n' "${line#port = }"; return; fi
                    done < "$f2b_jail"
                    return 1 ;;
                *) fail 'unexpected fail2ban query' ;;
            esac ;;
        *) fail 'unexpected fail2ban command' ;;
    esac
}
'''


@unittest.skipUnless(shutil.which("bash"), "requires Bash")
class HardeningTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.jail = self.root / "etc/fail2ban/jail.d/99-ssh-tg-notify.local"
        self.stamp = self.root / "conf/fail2ban.sha256"

    def run_case(self, mode="harden", *, success=True, script="", **changes):
        env = dict(os.environ, MANAGER="apt-get", PORTS="port 2229", BACKEND="iptables",
                   FAIL_AT="", SOCKET="", JAILS="sshd")
        env.update(changes)
        result = subprocess.run([shutil.which("bash"), "--noprofile", "--norc", "-s", "--", mode],
                                cwd=self.root, env=env, input=MOCKS + FRAGMENT + script,
                                encoding="utf-8", errors="replace", capture_output=True, timeout=20)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result.stdout

    def test_custom_ports_idempotence_and_undo(self):
        ports = "port 2229\nport 2229\nport 2200"
        self.run_case(PORTS=ports)
        self.assertIn("port = 2229,2200\n", self.jail.read_text())
        self.assertIn("banaction = iptables-multiport", self.jail.read_text())
        self.assertIn("fail2ban python3-systemd", (self.root / "calls").read_text())
        calls = (self.root / "calls").read_text()
        self.run_case(PORTS=ports)
        self.run_case("hardening-status", PORTS=ports)
        self.run_case("hardening-status", PORTS="port 1234", success=False)
        self.assertEqual(calls, (self.root / "calls").read_text())
        self.run_case("undo-hardening", JAILS="sshd, http", success=False)
        self.assertTrue((self.root / "active").exists())
        self.run_case("undo-hardening")
        self.assertFalse(self.jail.exists())
        self.assertFalse(self.stamp.exists())
        self.assertTrue((self.root / "installed").exists())
        self.assertTrue((self.jail.parent / "defaults-debian.conf").exists())
        self.assertFalse((self.root / "enabled").exists())

    def test_socket_ports_and_dnf_nft(self):
        self.run_case(MANAGER="dnf", BACKEND="nft", SOCKET="Listen=[::]:2022 (Stream)\nListen=0.0.0.0:2022 (Stream)")
        cfg = self.jail.read_text()
        self.assertIn("port = 2022\n", cfg)
        self.assertIn("banaction = nftables-multiport", cfg)
        self.assertIn("dnf -y", (self.root / "calls").read_text())

    def test_yum_firewalld_and_local_edits(self):
        self.run_case(MANAGER="yum", BACKEND="firewall-cmd")
        self.assertIn("yum -y", (self.root / "calls").read_text())
        self.assertIn("banaction = firewallcmd-rich-rules", self.jail.read_text())
        changed = self.jail.read_text() + "# manual change\n"
        self.jail.write_text(changed)
        self.run_case("undo-hardening", success=False)
        self.run_case(success=False)
        self.assertEqual(self.jail.read_text(), changed)
        self.assertTrue((self.root / "active").exists())

    def test_invalid_port_or_mask_never_installs(self):
        for port in ("", "port 70000", "port 0", "port invalid"):
            self.run_case(PORTS=port, success=False)
        (self.root / "masked").touch()
        self.run_case(success=False)
        self.assertTrue((self.root / "masked").exists())
        self.assertFalse((self.root / "calls").exists())

    def test_existing_policy_is_not_taken_over(self):
        self.jail.parent.mkdir(parents=True)
        manual = self.jail.parent / "local.local"
        manual.write_text("[sshd]\nmaxretry = 7\n")
        self.run_case(success=False)
        for state in ["active", "enabled", "installed"]:
            (self.root / state).touch()
        self.run_case()
        self.assertFalse(self.jail.exists())
        self.assertFalse((self.root / "calls").exists())
        self.assertIn("7", manual.read_text())

    def test_failed_stage_rolls_back_only_guard(self):
        for when in ["package", "validate", "start", "verify", "port"]:
            with self.subTest(when=when):
                self.run_case(FAIL_AT=when, success=False)
                for state in ["active", "enabled", "masked"]:
                    self.assertFalse((self.root / state).exists(), state)
                self.assertFalse(self.jail.exists())
                self.assertFalse(self.stamp.exists())
                self.assertFalse(list((self.root / "run").glob("ssh-tg-*")))
                self.assertFalse(list((self.root / "run/systemd/system").iterdir()))

    def test_effective_listen_address_overrides_global_port(self):
        self.run_case(PORTS="port 22\nlistenaddress 192.0.2.1:2223\nlistenaddress [::]:2223")
        self.assertIn("port = 2223\n", self.jail.read_text())

    def test_new_install_auto_only_and_errors_nonfatal(self):
        for mode in ["update", "setup-admin", "setup-visitor", "uninstall"]:
            self.run_case(mode, script='[[ $hardening == skip ]]\n')
        self.run_case("agent", FAIL_AT="package", script='''
[[ $hardening == auto ]]
if ! f2b_apply; then printf 'preserved\\n'; else exit 1; fi
[[ ! -e masked ]]
''')
        (self.root / "conf/agent.json").touch()
        self.run_case("hub", script='[[ $hardening == skip ]]\n')


if __name__ == "__main__":
    unittest.main()
