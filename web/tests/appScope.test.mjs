import test from 'node:test'
import assert from 'node:assert/strict'
import { canAuthorize, certificateState, matchesNode, panelOrigin, scopeChanges, manualPolicy, normalizedPolicy, retainedScope } from '../src/lib/appScope.ts'

test('automatic modes never pre-grant a fleet and exclusions take priority', () => {
  const nodes = [{id: 1, team: 'a'}, {id: 2, team: 'b'}, {id: 3, team: 'a'}]
  const policy = {mode: 'teams', teams: ['a'], blocked: [3]}
  assert.equal(manualPolicy().mode, 'manual')
  assert.deepEqual(retainedScope(policy, [1,2,3], [], nodes), [1])
  assert.deepEqual(retainedScope(policy, [], [1,2,3], nodes), [])
  const auto = normalizedPolicy({...policy, mode: 'auto'})
  assert.deepEqual(auto.teams, [])
  assert.deepEqual(retainedScope(auto, [1,2,3], [], nodes), [1,2])
  assert.deepEqual(retainedScope({...auto, mode: 'manual'}, [2], [1,3], nodes), [1])
})

test('DNS panel accepts only HTTPS origins and normalizes host, port and slash', () => {
  assert.equal(panelOrigin(' https://DNS.example.com:443/ '), 'https://dns.example.com')
  assert.equal(panelOrigin('https://[::1]:8443/'), 'https://[::1]:8443')
  for (const invalid of ['', 'http://dns.test', 'https://', 'https://u:p@dns.test', 'https://dns.test/panel',
    'https://dns.test#servers', 'https://dns.test?', 'https://dns.test:65536', 'https://dns.test\\path']) {
    assert.equal(panelOrigin(invalid), '')
  }
})

test('only paired online or offline nodes can be selected', () => {
  const statuses = ['online', 'pending', 'expired', 'offline', 'revoked']
  assert.deepEqual(statuses.filter(status => canAuthorize({status})), ['online', 'offline'])
})

test('search matches team, host, name and exact #ID even without metadata', () => {
  const node = { name: 'Web', hostname: 'EDGE-01', team: '生产环境' }
  for (const query of ['web', ' edge ', '生产', '12']) assert.ok(matchesNode(node, 12, query))
  assert.equal(matchesNode(node, 12, '#1'), false)
  assert.ok(matchesNode(undefined, 12, '#12'))
})

test('reordering the same scope is not an authorization change', () => {
  assert.deepEqual(scopeChanges([1, 2], [2, 1]), {added: [], removed: []})
  assert.deepEqual(scopeChanges([1, 2], [2, 3]), {added: [3], removed: [1]})
  assert.deepEqual(scopeChanges([1], []), {added: [], removed: [1]})
})

test('pending, empty, outdated and unhealthy certificate reports are distinct', () => {
  const ok = { total: 0, updated: 100, failed: 0, expiring: 0 }
  assert.equal(certificateState({...ok, total: null}, 2000), 'pending')
  assert.equal(certificateState(ok, 1900), 'synced')
  assert.equal(certificateState(ok, 1901), 'stale')
  assert.equal(certificateState({...ok, total: 2, expiring: 1}, 150), 'expiring')
  assert.equal(certificateState({...ok, total: 2, failed: 1, expiring: 1}, 150), 'failed')
})
