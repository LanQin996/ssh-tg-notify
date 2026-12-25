import test from 'node:test'
import assert from 'node:assert/strict'
import { filterDefaults, nextServerName, serverList } from '../src/lib/serverList.ts'

const fixture = [
  {id:1,name:'阿里云',status:'revoked',seen:10,team:''},
  {id:2,name:'edge-10',status:'online',seen:30,team:'all',hostname:'Node-A',os:'Debian',version:'1.10.0'},
  {id:3,name:'edge-2',status:'offline',seen:20,team:''},
  {id:4,name:'edge-12',status:'pending',seen:null,team:'海外'},
  {id:5,name:'edge-11',status:'expired',seen:null,team:''},
]
const ids = options => serverList(fixture,{...filterDefaults(),...options}).visible.map(n=>n.id)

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
