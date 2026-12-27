import test from 'node:test'
import assert from 'node:assert/strict'
import { cloneSettings, newOverride, policyError, policyOptions } from '../src/lib/loginPolicy.ts'

test('policy targets separate numeric team names from node IDs and keep stale policies editable', () => {
  const options = policyOptions([
    { id:1, team:'1', name:'alpha', status:'online' },
    { id:2, team:'1', name:'beta', status:'offline' },
    { id:3, team:'old', name:'revoked', status:'revoked' },
  ], [newOverride({team:'old'}), newOverride({node:4})])
  assert.deepEqual([...options.keys()], ['team:1', 'node:1', 'node:2', 'team:old', 'node:4'])
  assert.match(options.get('node:1').label, /alpha/)
  assert.match(options.get('team:old').label, /无匹配/)
})

test('drafts keep inheritance distinct from disabling a rule or clearing trust', () => {
  const item = newOverride({team:'prod'})
  item.unusual = [21, 7]
  const saved = { login_rules:{trusted:''}, login_overrides:[item] }
  const draft = cloneSettings(saved)
  const edit = draft.login_overrides[0]
  edit.trusted = ''
  edit.cross_nodes = false
  edit.unusual[0] = 23
  assert.equal(item.trusted, null)
  assert.equal(item.cross_nodes, null)
  assert.equal(item.unusual[0], 21)
  assert.equal(policyError(draft), '')
  edit.trusted = '::1\n'.repeat(33)
  assert.match(policyError(draft), /prod.*32/)
  edit.trusted = null
  edit.merge_minutes = 61
  assert.match(policyError(draft), /prod.*60/)
})
