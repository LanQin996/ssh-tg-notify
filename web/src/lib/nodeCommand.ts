// Pinned to the LF bytes published with v1.10.0. The script includes the DER
// public key; the source serving a bundle cannot choose its own verification key.
export const launcherHash = 'e9e315b591ca5e9fad34333d045889950a4bdb1cf79716634e922823c476aa3e'
const official = 'https://github.com/LanQin996/ssh-tg-notify/releases/download/v1.10.0'
const modes = ['auto','priority','hub','cdn1','github','ghfast']
const safe = (s: string) => {
  if (!/^https:\/\/[A-Za-z0-9._-]+(:[0-9]+)?(?:\/[A-Za-z0-9_~.-]+)*$/.test(s) || s.length > 480 || s.split('/').some(p => p === '..' || p === '.')) return false
  try { const u = new URL(s); return !!u.hostname && u.hostname !== 'github.com' && u.port !== '0' } catch { return false }
}
// Keep the single-use code out of sudo/bash argv, URLs, curl stdin and the
// environment. Like any pasted command, the line can be saved by shell history.
const launch = [
  'set +x; set -euo pipefail; umask 077; export PATH=/usr/sbin:/usr/bin:/sbin:/bin',
  'IFS= read -r pairing; t=$(mktemp /var/tmp/lanqin-boot.XXXXXXXX); trap "rm -f -- $t" EXIT',
  'origin=$1 kind=$2 modules=$3 strategy=$4 mirror=$5 protection=$6; shift 6',
  'for url in "$@"; do follow=; [[ $url != https://github.com/* ]] || follow=-L',
  '  if (ulimit -f 64; curl -qfsS $follow --noproxy "*" --proto "=https" --proto-redir "=https" --max-redirs 4 --connect-timeout 4 --max-time 18 --max-filesize 32768 -o "$t" "$url/lanqin-bootstrap.sh" </dev/null) &&' +
  '    printf "%s  %s\\n" "' + launcherHash + '" "$t" | sha256sum -c --status -; then' +
  '    printf "%s\\n" "$pairing" | /bin/bash "$t" "$origin" "$kind" "$modules" "$strategy" "$mirror" "$protection"; exit 0',
  '  fi',
  'done',
  'echo "无法下载可信引导程序，请检查下载源及版本" >&2; exit 1',
].join('; ')

export function nodeCommand(origin: string, kind: 'ssh'|'cert', both: boolean, strategy: string, raw: string, skip: boolean, pair = '') {
  if (!['ssh','cert'].includes(kind) || /[\r\n]/.test(pair)) return ''
  const mirror = raw.trim().replace(/\/+$/, '')
  if (!safe(origin) || new URL(origin).origin !== origin || !modes.includes(strategy) || (mirror && !safe(mirror)) || (!mirror && strategy === 'cdn1')) return ''
  if (pair && !(kind === 'ssh' ? /^[a-f0-9]{64}$/ : /^[a-zA-Z0-9]{16,64}\.[a-zA-Z0-9]{16,64}$/).test(pair)) return ''
  const sources: Record<string,string> = { hub: origin + '/api/v1/node-files', cdn1: mirror, github: official, ghfast: 'https://ghfast.top/' + official }
  const urls = ['auto','priority'].includes(strategy) ? Object.values(sources).filter(Boolean) : [sources[strategy]]
  const args = [origin, kind, both ? 'all' : kind, strategy, mirror, skip ? 'skip' : 'auto', ...urls]
  const quote = (s: string) => "'" + s.replaceAll("'", "'\\''") + "'"
  return '(set +x; r=; [ "$(id -u)" = 0 ] || r=sudo; printf "%s\\n" ' + quote(pair) + ' | $r env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -c ' + quote(launch) + ' lanqin ' + args.map(quote).join(' ') + ')'
}
