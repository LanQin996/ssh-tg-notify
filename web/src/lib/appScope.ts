import type { Server } from './api'

export interface Summary {
  id: number
  total: number | null
  expiring: number | null
  failed: number | null
  seen: number | null
  updated: number | null
}
export const modeNames = { manual: '手动授权', auto: '自动关联', teams: '指定分组' }
export interface Policy { mode: keyof typeof modeNames; teams: string[]; blocked: number[] }
export interface AppStatus { origin: string | null; nodes: Summary[]; policy: Policy; pending: number; revision: string }

export function manualPolicy(): Policy { return { mode: 'manual', teams: [], blocked: [] } }

export function normalizedPolicy(policy: Policy): Policy {
  return {
    mode: policy.mode,
    teams: policy.mode === 'teams' ? [...policy.teams].sort() : [],
    blocked: [...policy.blocked].sort((a, b) => a - b),
  }
}

// In automatic modes only existing matches can be retained. New grants
// require a verified request followed by DNS approval, not a list of IDs.
export function retainedScope(policy: Policy, current: number[], manual: number[], nodes: Server[]) {
  const denied = new Set(policy.blocked)
  const teams = new Map(nodes.map(n => [n.id, n.team]))
  return (policy.mode === 'manual' ? manual : current).filter(id =>
    !denied.has(id) && (policy.mode !== 'teams' || policy.teams.includes(teams.get(id) ?? '')))
}

export function canAuthorize(node: Server) {
  return node.status === 'online' || node.status === 'offline'
}

export function panelOrigin(input: string) {
  const value = input.trim().replace(/\/+$/, '')
  if (!/^https:\/\/[^/?#@\\\s]+$/i.test(value)) return ''
  try { return new URL(value).origin } catch { return '' }
}

export function matchesNode(node: Server | undefined, id: number, input: string) {
  const query = input.trim().toLowerCase()
  if (/^#\d+$/.test(query)) return query === '#' + id
  return !query || [node?.name, node?.hostname, node?.team, '#' + id]
    .some(field => field?.toLowerCase().includes(query))
}

export function scopeChanges(current: number[], draft: number[]) {
  const before = new Set(current), after = new Set(draft)
  return {
    added: draft.filter(id => !before.has(id)),
    removed: current.filter(id => !after.has(id)),
  }
}

export const certificateLabels = {pending:'等待同步',stale:'摘要过期',failed:'存在异常',expiring:'即将到期',synced:'已同步'}

export function certificateState(row: Summary, now: number): keyof typeof certificateLabels {
  if (row.total === null) return 'pending'
  if (!row.updated || now - row.updated > 1800) return 'stale'
  if (row.failed) return 'failed'
  if (row.expiring) return 'expiring'
  return 'synced'
}
