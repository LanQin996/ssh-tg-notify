import test from 'node:test'
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {spawnSync} from 'node:child_process'
import {nodeCommand,launcherHash} from '../src/lib/nodeCommand.ts'

const bootstrap = readFileSync(new URL('../../deploy/lanqin-bootstrap.sh',import.meta.url),'utf8')
const origin='https://admin.example.test:8443'
const secret='a'.repeat(64)
function bash(args,input){
 const r=spawnSync('bash',args,{input,encoding:'utf8',timeout:10000})
 assert.equal(r.status,0,r.stderr||r.error?.message)
 return r.stdout
}
test('both hash pins match the bytes distributed',()=>{
 assert.equal(createHash('sha256').update(bootstrap).digest('hex'),launcherHash)
 const der=Buffer.from(bootstrap.match(/'([a-zA-Z0-9+/=]{564})'/)[1],'base64')
 assert.equal(createHash('sha256').update(der).digest('hex'), bootstrap.match(/^pin=([a-f0-9]{64})$/m)[1])
 bash(['-n'],bootstrap)
})
test('all installers agree on supported architectures and reject unknown platforms',()=>{
  const scripts=[bootstrap,...['../../install.sh','../../deploy/node-install.sh'].map(p=>readFileSync(new URL(p,import.meta.url),'utf8'))]
  for (const script of scripts) {
    const selection=script.split('case $(uname -sm) in')[1].split('esac')[0]
    const harness='uname(){ printf "%s" "$platform"; }; fail(){ exit 1; }; platform=$1; case $(uname -sm) in'+selection+'esac; printf "%s" "$arch"'
    for (const arch of ['x86_64','arm64','aarch64']) {
      assert.equal(bash(['-c',harness,'test','Linux '+arch],''),arch==='arm64'?'aarch64':arch)
    }
    const result=spawnSync('bash',['-c',harness,'test','Linux i686'],{encoding:'utf8'})
    assert.ok(result.status===1 || result.stdout==='unsupported')
  }
  assert.ok(bootstrap.indexOf('openssl dgst -sha256 -verify') < bootstrap.indexOf('tar -tzf package'))
  assert.match(bootstrap,/ssh-tg-agent-linux-\$arch\.tar\.gz/)
})
test('only a validated code on stdin and fixed options are passed to the installer',()=>{
 for(const mode of ['auto','priority','github','hub','ghfast','cdn1']){
  const cmd=nodeCommand(origin,'ssh',true,mode,'https://cdn.example.test/dist',true,secret)
  assert.ok(cmd.length>0 && cmd.length<4096 && !cmd.includes('\n'))
  assert.equal(cmd.split(secret).length,2)
  assert.ok(!cmd.split('/bin/bash -c ')[1].includes(secret))
  assert.equal(cmd.includes('ghfast.top'),['auto','priority','ghfast'].includes(mode))
  bash(['-n'],cmd)
  const inner=cmd.split("/bin/bash -c '")[1].split("' lanqin ")[0]
  bash(['-n'],inner)
 }
 assert.ok(nodeCommand(origin,'cert',false,'auto','',false,'A'.repeat(26)+'.'+'B'.repeat(26)))
 for(const value of ["' ; exit 1",'https://cdn.test/?key=1','https://x.test/$USER','http://bad.test']){
  assert.equal(nodeCommand(origin,'cert',false,'auto',value,false),'')
  assert.equal(nodeCommand(origin,'ssh',false,'auto','',false,value),'')
 }
 assert.equal(nodeCommand(origin,'cert',false,'cdn1','',false),'')
})
test('ghfast is deferred, never used for pinned primary or on primary success',()=>{
 const choose=bootstrap.slice(bootstrap.indexOf('choose() {'),bootstrap.indexOf('choose || fail'))
 const harness=choose+'\n'+[
  'compgen(){ return 0; }',
  'sort(){ echo "1.9.0 0.1 0"; }',
  'probe(){ echo "probe-$1"; echo "1.9.0 0.2 3" > rank.3; }',
  'try_source(){ echo "try-$1"; [[ $1 == 3 || $primary == ok ]]; }',
  `d=$(mktemp -d) || exit 1; cd "$d" || exit 1; trap 'rm -f ranking rank.3; cd /; rmdir "$d"' EXIT`,
  'strategy=$1; primary=$2; choose || echo refused',
 ].join('\n')
 const invoke=(mode,state)=>bash(['-c',harness,'test',mode,state],'')
 assert.equal(invoke('auto','ok').trim(),'try-0')
 assert.match(invoke('auto','error'),/try-0[\s\S]+probe-3[\s\S]+try-3/)
 assert.doesNotMatch(invoke('hub','error'),/probe-3|try-3/)
})

test('certificate discovery sends only a challenge to the Hub and requires a confirmed origin',()=>{
 const installer=readFileSync(new URL('../../deploy/node-install.sh',import.meta.url),'utf8')
 const pair=installer.split('pair_via_ssh() {')[1].split('\n}')[0]
 const runner=`
 set -euo pipefail
 agent=cert-agent account=cert-service
 runuser(){
   local value
   read -r value
   case "$5" in
     pair-request) [[ "$value" == "$expected" ]] || return 1; printf '%s\n' '27 https://dns.example.test' ;;
     link) [[ "$4" == cert-agent && "$6" == https://dns.example.test && "$value" == "$mock" ]] || return 1; printf 'linked\n' ;;
     *) return 1 ;;
   esac
 }
 mock=$1 expected=$2
 openssl(){ printf '%s\n' "$mock"; }
 pair_via_ssh(){${pair}
 }
 pair_via_ssh || printf 'stop-%s\n' "$?"
 `
 const hash=createHash('sha256').update(secret).digest('hex')
 const invoke=answer=>bash(['-c',runner,'test',secret,hash],answer+'\n')
 const out=invoke('')
 assert.ok(out.includes(hash.slice(0,10)))
 assert.ok(out.includes('linked'))
 assert.ok(!out.includes(secret))
 assert.match(invoke('m'),/stop-2/)
 assert.match(invoke('q'),/stop-1/)
})

test('certificate repair discovers the linked controller, never silently falls back, and keeps SSH separate',()=>{
 const installer=readFileSync(new URL('../../deploy/node-install.sh',import.meta.url),'utf8')
 const functions=installer.slice(installer.indexOf('pair_via_ssh() {'),installer.indexOf('if [[ $mode == --cert-repair ]]; then'))
 assert.match(installer,/if \[\[ \$mode == --cert-repair \]\]; then[\s\S]*?pair_certificate repair; else pair_certificate enroll; fi/)
 const runner=String.raw`
 set -euo pipefail
 ${functions}
 mock=$1 expected=$2 scenario=$3
 agent=cert-agent account=cert-service mode=--cert-repair
 kind='' pair='' origin=https://panel.example.test
 openssl(){ printf '%s\n' "$mock"; }
 ssh_pairing_available(){ [[ $scenario != standalone ]]; }
 runuser(){
   local value
   read -r value || return 1
   [[ $* != *"$mock"* ]] || return 1
   case $5 in
     pair-request) [[ $value == "$expected" ]] || return 1; printf '%s\n' '27 https://dns.example.test' ;;
     associate) [[ $4 == cert-agent && $6 == https://dns.example.test && $value == "$mock" ]] || return 1; printf 'matched\n' ;;
     relink|link) [[ $4 == cert-agent && $6 == https://dns.example.test && $value == "$mock" && $scenario != denied ]] || return 1; printf 'grant-%s\n' "$5" ;;
     repair) [[ $4 == cert-agent && $6 == "$origin" && $value == code.sample ]] || return 1; printf 'manual-grant\n' ;;
     *) return 1 ;;
   esac
 }
 case $scenario in
   supplied) kind=cert; pair=code.sample ;;
   ssh) kind=ssh; pair=not-a-cert-code ;;
   initial) pair_certificate enroll; exit ;;
   associate) pair_via_ssh associate || printf 'stopped\n'; exit ;;
 esac
 pair_certificate repair || printf 'stopped\n'
 `
 const hash=createHash('sha256').update(secret).digest('hex')
 const invoke=(scenario,input='\n')=>bash(['-c',runner,'test',secret,hash,scenario],input)
 for(const scenario of ['automatic','ssh']) {
   const result=invoke(scenario)
   assert.ok(result.includes(hash.slice(0,10)) && result.includes('grant-relink'))
   assert.ok(!result.includes(secret) && !result.includes('not-a-cert-code'))
 }
 assert.match(invoke('initial'),/grant-link/)
 assert.match(invoke('associate'),/matched/)
 assert.match(invoke('associate','q\n'),/stopped/)
 assert.doesNotMatch(invoke('associate','m\n'),/manual-grant|grant-relink|matched/)
 assert.match(invoke('supplied',''),/manual-grant/)
 const manual='https://panel.example.test\ncode.sample\n'
 assert.match(invoke('automatic','m\n'+manual),/manual-grant/)
 for (const [scenario,input] of [['automatic','q\n'],['standalone','\n'],['denied','\n']]) {
   const result=invoke(scenario,input+manual)
   assert.match(result,/stopped/)
   assert.doesNotMatch(result,/manual-grant|grant-relink/)
 }
})

test('upgrade with a pending transaction does not run recovery or start sync',()=>{
 const installer=readFileSync(new URL('../../deploy/node-install.sh',import.meta.url),'utf8')
 const start=installer.indexOf('if [[ -e $base/journal',installer.lastIndexOf('systemctl daemon-reload'))
 const end=installer.indexOf('if [[ $mode == --cert-update ]]',start)
 assert.ok(start>0 && end>start)
 const guard=installer.slice(start,end)
 for(const file of ['journal','native-journal']) {
   assert.ok(guard.includes('-L $base/'+file))
   const run='set -eu; base=/no-such-test-dir; helper=false; systemctl(){ exit 10; }; commit_upgrade(){ printf committed; }; '+guard.replaceAll('$base/'+file,'/dev/null')+'printf unexpected'
   assert.equal(bash(['-c',run],''),'committed')
 }
})

test('only an interactive retained identity rejected by DNS can offer one confirmed relink',()=>{
 const installer=readFileSync(new URL('../../deploy/node-install.sh',import.meta.url),'utf8')
 const sync=installer.slice(installer.indexOf('sync_certificate() {'),installer.indexOf('if [[ $mode == --cert-repair ]]; then'))
 const runner=String.raw`
 set -euo pipefail
 ${sync}
 result=$1 retained=$2 terminal=$3
 starts=0 repairs=0
 interactive_terminal(){ [[ $terminal == yes ]]; }
 ssh_pairing_available(){ return 0; }
 pair_certificate(){ [[ $1 == repair ]] || return 1; repairs=$((repairs+1)); }
 systemctl(){
   if [[ $1 == show ]]; then printf '%s\n' "$result"; return; fi
   starts=$((starts+1))
   [[ $result == 0 || $starts == 2 ]]
 }
 sync_certificate "$retained" || printf 'stopped\n'
 printf 'starts=%s repairs=%s\n' "$starts" "$repairs"
 `
 const invoke=(code,retained='yes',tty='yes',answer='y')=>bash(['-c',runner,'test',code,retained,tty],answer+'\n')
 assert.match(invoke('0'),/starts=1 repairs=0/)
 assert.match(invoke('77'),/starts=2 repairs=1/)
 for (const result of [invoke('1'),invoke('78'),invoke('77','no'),invoke('77','yes','no'),invoke('77','yes','yes','n')]) {
   assert.match(result,/stopped\s+starts=1 repairs=0/)
 }
})
