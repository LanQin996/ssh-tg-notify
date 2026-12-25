import type { NodeState, Server } from './api'

export type NodeFilter = 'all' | NodeState
export type NodeSort = 'newest' | 'name' | 'heartbeat'
export interface NodeFilters {
  state: NodeFilter
  search: string
  group: string
  sort: NodeSort
}
export function filterDefaults(state: NodeFilter = 'all'): NodeFilters {
  return {state, search:'', group:'all', sort:'newest'}
}

const byName = new Intl.Collator('zh-CN', {numeric:true, sensitivity:'base'})
export function serverList(nodes: Server[], filters: NodeFilters) {
  const counts = {all:0, online:0, offline:0, pending:0, expired:0, revoked:0}
  const query = filters.search.trim().toLowerCase()
  const visible = nodes.filter(n => {
    counts[n.status]++
    if (n.status !== 'revoked') counts.all++
    if (filters.state === 'all' ? n.status === 'revoked' : filters.state !== n.status) return false
    // Prefix real team names so a team named "all" is still selectable.
    if (filters.group !== 'all' && filters.group !== 'team:'+n.team) return false
    if (query.startsWith('#') && /^#[0-9]+$/.test(query)) return String(n.id) === query.slice(1)
    return !query || [n.name,n.hostname,n.os,n.team,'#'+n.id,n.version && 'v'+n.version]
      .some(field => field?.toLowerCase().includes(query))
  })
  visible.sort((a,b) => {
    if (filters.sort === 'name') return byName.compare(a.name,b.name) || a.id-b.id
    if (filters.sort === 'heartbeat') return (b.seen??0)-(a.seen??0) || b.id-a.id
    return b.id-a.id
  })
  return {counts, visible}
}

// A revoked name stays attached to its historical logs. The Hub limits new
// names by UTF-8 byte length, not the number of characters in the input.
export function nextServerName(name: string, nodes: Server[]) {
  const taken = new Set(nodes.map(n => n.name))
  const encoder = new TextEncoder()
  const stem = Array.from(name)
  for (let n=2; ; n++) {
    const suffix = '-'+n
    while (encoder.encode(stem.join('')+suffix).length > 128) stem.pop()
    const candidate = stem.join('').trimEnd()+suffix
    if (!taken.has(candidate)) return candidate
  }
}
