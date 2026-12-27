import test from 'node:test'
import assert from 'node:assert/strict'
import { queueWait, rate, reportPath, resultLabel } from '../src/lib/delivery.ts'

test('queue age distinguishes an empty queue from a fresh task and long backlogs',()=>{
  assert.equal(queueWait(null),'—')
  assert.equal(queueWait(0),'0 秒')
  assert.equal(queueWait(119),'1 分钟')
  assert.equal(queueWait(90061),'25 小时 1 分钟')
})

test('delivery filters preserve false and encode non-ASCII kinds', () => {
  const path=reportPath({channel:'Telegram',kind:'登录',node:'42',failed:'false'},3)
  assert.deepEqual(Object.fromEntries(new URLSearchParams(path.split('?')[1])),
    {page:'3',channel:'Telegram',kind:'登录',node:'42',failed:'false'})
  assert.equal(reportPath({channel:'',kind:'',node:'',failed:''},1),'bot?page=1')
})
test('success ratio and result descriptions distinguish transport, rate and permission failures',()=>{
  assert.equal(rate({total:0,success:0}),'—')
  assert.equal(rate({total:3,success:2}),'66.7%')
  assert.equal(resultLabel(204),'已投递')
  assert.match(resultLabel(0),/网络/)
  assert.match(resultLabel(403),/权限/)
  assert.match(resultLabel(429),/限流/)
  assert.match(resultLabel(503),/上游/)
})
