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

test('upgrade with a pending transaction does not run recovery or start sync',()=>{
 const installer=readFileSync(new URL('../../deploy/node-install.sh',import.meta.url),'utf8')
 const afterReload=installer.slice(installer.lastIndexOf('systemctl daemon-reload')+'systemctl daemon-reload'.length)
 const guard=afterReload.slice(0,afterReload.indexOf('if [[ ! -s $conf/sites.json ]]'))
 assert.ok(guard.includes('if [[ -e $base/journal ]]'))
 const run='set -eu; helper=false; systemctl(){ exit 10; }; '+guard.replace('$base/journal','/dev/null')+'printf unexpected'
 assert.equal(bash(['-c',run],''),'')
})
