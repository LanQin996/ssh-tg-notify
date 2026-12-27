import test from 'node:test'
import assert from 'node:assert/strict'
import { policyPatch } from '../src/lib/fleetPolicy.ts'
import { compareVersion, filterDefaults, fleetSummary, healthIssues, inventoryCsv, nextServerName, serverList, unitLabel } from '../src/lib/serverList.ts'

const fixture = [
  {id:1,name:'阿里云',status:'revoked',seen:10,team:''},
  {id:2,name:'edge-10',status:'online',seen:30,team:'all',hostname:'Node-A',os:'Debian',version:'1.10.0'},
  {id:3,name:'edge-2',status:'offline',seen:20,team:''},
  {id:4,name:'edge-12',status:'pending',seen:null,team:'海外'},
  {id:5,name:'edge-11',status:'expired',seen:null,team:''},
]
const ids = options => serverList(fixture,{...filterDefaults(),...options}).visible.map(n=>n.id)

test('tag search composes with team without changing node status',()=>{
  const node={...fixture[1],tags:['API','外网'],maintenance_until:300}
  const result=serverList([node],{...filterDefaults('online'),search:'api',group:'team:all'})
  assert.deepEqual(result.visible,[node])
  assert.equal(result.counts.online,1)
})
test('partial policies preserve mixed switches, support explicit clears and never extend maintenance implicitly',()=>{
  const keep={login:'keep',offline:'keep',recovery:'keep'}
  assert.deepEqual(policyPatch({...keep,login:'off',tags:' prod，prod,数据库 ',minutes:15}),
    {login:false,tags:['prod','数据库'],maintenance_minutes:15})
  assert.deepEqual(policyPatch({...keep,team:' ',tags:'',minutes:0}),{team:'',tags:[],maintenance_minutes:0})
  const original={team:'edge',login:true,offline:false,recovery:true,tags:['prod'],maintenance_until:300}
  assert.deepEqual(policyPatch({team:' edge ',login:'on',offline:'on',recovery:'on',tags:'prod'},original),{offline:true})
  for(const patch of [{},{minutes:10081},{minutes:1.5},{team:'网'.repeat(22)},{tags:'网'.repeat(11)}])
    assert.throws(()=>policyPatch({...keep,...patch}))
})

test('current excludes the archive; the five statuses are counted before searching',()=>{
  assert.deepEqual(ids({}),[5,4,3,2])
  assert.deepEqual(ids({state:'revoked'}),[1])
  assert.deepEqual(serverList(fixture,{...filterDefaults('pending'),search:'x'}).counts,
    {all:4,online:1,offline:1,pending:1,expired:1,revoked:1})
})
test('filtering handles empty groups, reserved names, versions and exact IDs',()=>{
  assert.deepEqual(ids({group:'team:'}),[5,3])
  assert.deepEqual(ids({group:'team:all'}),[2])
  for(const search of ['node-a','DEBIAN','v1.10',' #2 '])assert.deepEqual(ids({search}),[2])
  assert.deepEqual(ids({search:'海外',state:'online'}),[])
  assert.deepEqual(ids({search:'海外',state:'pending'}),[4])
})
test('numeric names and heartbeat sorting do not modify the overview',()=>{
  assert.deepEqual(ids({sort:'name'}),[3,2,5,4])
  assert.deepEqual(ids({sort:'heartbeat'}),[2,3,5,4])
  assert.deepEqual(fixture.map(n=>n.id),[1,2,3,4,5])
})
test('reconnect keeps the existing name and fits the new one within 128 UTF-8 bytes',()=>{
  assert.equal(nextServerName('阿里云',[...fixture,{name:'阿里云-2'}]),'阿里云-3')
  const name=nextServerName('🌏'.repeat(32),[])
  assert.ok(Buffer.byteLength(name)<=128)
  assert.equal(name,'🌏'.repeat(31)+'-2')
})

test('versions compare numeric parts without presenting previews as upgrades',()=>{
  assert.equal(compareVersion('1.9.9','1.10.0'),'older')
  assert.equal(compareVersion('2.0.0','1.11.7'),'newer')
  assert.equal(compareVersion('1.11.7','1.11.7'),'same')
  for (const v of [null,'','01.9.3','1.9.0-alpha','v1.9.0','4294967296.0.0']) {
    assert.equal(compareVersion(v,'1.10.0'),'unknown')
  }
})
test('inventory contains only paired rows, neutralizes formulas and omits private fields',()=>{
  const csv = inventoryCsv([...fixture,{...fixture[1],id:7,name:'=1+2',team:'"East",1',credential:'do-not-export'}],'1.12.0')
  assert.equal(csv.split('\r\n').length,4)
  assert.ok(csv.includes("'=1+2"))
  assert.ok(csv.includes('"""East"",1"'))
  assert.ok(!csv.includes('do-not-export') && !csv.includes('Node-A'))
})
test('fleet filters compose with team and status without counting unpaired nodes',()=>{
  const base='1.12.0'
  assert.deepEqual(fleetSummary(fixture,base),{
    total:2,counts:{same:0,older:1,newer:0,unknown:1,attention:0},versions:[['1.10.0',1]]
  })
  const visible = options => serverList(fixture,{...filterDefaults(),...options},base).visible.map(n=>n.id)
  assert.deepEqual(visible({fleet:'older',group:'team:all'}),[2])
  assert.deepEqual(visible({fleet:'older',state:'offline'}),[])
  assert.deepEqual(visible({fleet:'unknown'}),[3])
  assert.deepEqual(visible({fleet:'v:1.10.0'}),[2])
})
test('optional absent components and old heartbeats do not create false live alarms',()=>{
  const node = {...fixture[1],health:{queued:0,evicted:4,cert:false,helper:false,fail2ban:null,
    timer:'inactive',socket:'inactive',jail_service:'unknown'}}
  assert.deepEqual(healthIssues(node),[])
  assert.equal(unitLabel(null,'unknown'),'状态未知')
  assert.equal(unitLabel(false,'inactive'),'未检测到')
  assert.equal(unitLabel(true,'active'),'运行中')
  assert.equal(unitLabel(true,'inactive'),'未运行')
  Object.assign(node.health,{queued:32,cert:true,timer:'failed'})
  assert.equal(healthIssues(node).length,3)
  assert.equal(fleetSummary([node],'1.12.0').counts.attention,1)
  assert.deepEqual(healthIssues({...node,status:'offline'}),[])
  assert.deepEqual(healthIssues({...node,health:null}),[])
})
