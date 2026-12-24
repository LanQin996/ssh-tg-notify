"""Build a standalone, readable Bash installer without embedding local config."""

from pathlib import Path


ROOT = Path(__file__).resolve().parent
FILES = ("ssh_tg_notify.py", "ssh-tg-notify.service", "ssh_tg_hub.py", "ssh-tg-hub.service", "install.sh")
OUTPUT = ROOT / "dist" / "ssh-tg-notify-install.sh"


def build():
    script = """#!/usr/bin/env bash
set -euo pipefail
work=$(mktemp -d /tmp/ssh-tg-notify.XXXXXXXX)
"""
    files = " ".join(f'"$work/{name}"' for name in FILES)
    script += f"trap 'rm -f -- {files}; rmdir -- \"$work\"' EXIT\n"
    for filename in FILES:
        source = (ROOT / ("install-python.sh" if filename == "install.sh" else filename)).read_text(encoding="utf-8")
        if "__SSH_TG_FILE__" in source.splitlines():
            raise ValueError("Here-document delimiter in " + filename)
        script += f"tee \"$work/{filename}\" >/dev/null <<'__SSH_TG_FILE__'\n"
        script += source.rstrip("\n") + "\n__SSH_TG_FILE__\n"
    script += 'bash "$work/install.sh" "$@"\n'
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_bytes(script.encode("utf-8"))
    print(OUTPUT)


if __name__ == "__main__":
    build()
