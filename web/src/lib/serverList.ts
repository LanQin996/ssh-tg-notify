import type { NodeState, Server, UnitState } from './api'

export type NodeFilter = 'all' | NodeState
export type NodeSort = 'newest' | 'name' | 'heartbeat'
export const versionLabels = { same: '版本一致', older: '低于基准', newer: '高于基准', unknown: '版本待确认' }
export type Comparison = keyof typeof versionLabels
export type FleetFilter = 'all' | Comparison | 'attention' | `v:${string}`
export interface NodeFilters {
  state: NodeFilter
  search: string
  group: string
  sort: NodeSort
  fleet: FleetFilter
}
export function filterDefaults(state: NodeFilter = 'all'): NodeFilters {
  return {state, search:'', group:'all', sort:'newest', fleet:'all'}
}

// Only compare canonical three-part releases. A preview is not a downgrade candidate.
export function releaseParts(value?: string | null) {
  if (!value || !/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(value)) return null
  const parts = value.split('.').map(Number)
  return parts.every(n => n <= 4294967295) ? parts : null
}
export function compareVersion(version: string | null, target: string): Comparison {
  const current = releaseParts(version), base = releaseParts(target)
  if (!current || !base) return 'unknown'
  for (let i=0; i<3; i++) {
    if (current[i] !== base[i]) return current[i] < base[i] ? 'older' : 'newer'
  }
  return 'same'
}

export async function cachedVersion() {
  const response = await fetch('/api/v1/node-files/lanqin-node-version.txt', {
    cache:'no-store', redirect:'error', credentials:'omit', signal:AbortSignal.timeout(5000),
  })
  const value = response.ok ? (await response.text()).trim() : ''
  return releaseParts(value) ? value : ''
}

export function unitLabel(present: boolean | null, state: UnitState) {
  if (state === 'failed') return '服务异常'
  if (state === 'active') return '运行中'
  if (present === false) return '未检测到'
  if (state === 'inactive' && present) return '未运行'
  return present ? '已安装 · 状态未知' : '状态未知'
}

export function healthIssues(node: Server) {
  const h = node.health
  if (!h || node.status !== 'online') return []
  const issues: string[] = []
  if (h.queued > 0) issues.push('待补报 '+h.queued+' 条')
  if (h.cert !== null && h.helper !== null && h.cert !== h.helper) issues.push('证书组件不完整')
  for (const [name,installed,state] of [
    ['证书定时器',h.cert,h.timer], ['Helper 套接字',h.helper,h.socket], ['Fail2ban',h.fail2ban,h.jail_service],
  ] as const) {
    if (state === 'failed' || (installed && state === 'inactive')) issues.push(name+' '+unitLabel(installed,state))
  }
  return issues
}

export function paired(node: Server) {
  return node.status === 'online' || node.status === 'offline'
}

// Only export the selected operational fields, never the entire node object.
export function inventoryCsv(nodes: Server[], target: string) {
  const cell = (value: string | number) => {
    const text = String(value)
    const safe = /^[=+@-]/.test(text.trimStart()) ? "'"+text : text
    return '"'+safe.replaceAll('"','""')+'"'
  }
  const lines = nodes.filter(paired).map(n=>[
    n.id,n.name,n.team,n.status==='online'?'在线':'离线',n.version??'',target,
    versionLabels[compareVersion(n.version,target)],n.seen ? new Date(n.seen*1000).toISOString() : '',
    n.health?.queued??'',n.health?.evicted??'',
    n.status==='offline'?'离线 · 历史数据':n.health?healthIssues(n).join('；'):'尚未上报',
  ].map(cell).join(','))
  return '\ufeff编号,分机,分组,状态,SSH Agent,版本基准,对比,心跳时间 UTC,待补报,累计溢出淘汰,运行提示\r\n'+lines.join('\r\n')
}

export function fleetSummary(nodes: Server[], target: string) {
  const counts = {same:0, older:0, newer:0, unknown:0, attention:0}
  const versions = new Map<string,number>()
  let total = 0
  for (const node of nodes) {
    if (!paired(node)) continue
    total++
    counts[compareVersion(node.version,target)]++
    if (healthIssues(node).length) counts.attention++
    if (node.version) versions.set(node.version,(versions.get(node.version)??0)+1)
  }
  return {total,counts,versions:[...versions].sort((a,b)=>b[1]-a[1] || byName.compare(b[0],a[0]))}
}

const byName = new Intl.Collator('zh-CN', {numeric:true, sensitivity:'base'})
export function serverList(nodes: Server[], filters: NodeFilters, target = '') {
  const counts = {all:0, online:0, offline:0, pending:0, expired:0, revoked:0}
  const query = filters.search.trim().toLowerCase()
  const visible = nodes.filter(n => {
    counts[n.status]++
    if (n.status !== 'revoked') counts.all++
    if (filters.state === 'all' ? n.status === 'revoked' : filters.state !== n.status) return false
    if (filters.fleet && filters.fleet !== 'all') {
      if (!paired(n)) return false
      if (filters.fleet === 'attention') {
        if (!healthIssues(n).length) return false
      } else if (filters.fleet.startsWith('v:')) {
        if (n.version !== filters.fleet.slice(2)) return false
      } else if (compareVersion(n.version,target) !== filters.fleet) return false
    }
    // Prefix real team names so a team named "all" is still selectable.
    if (filters.group !== 'all' && filters.group !== 'team:'+n.team) return false
    if (query.startsWith('#') && /^#[0-9]+$/.test(query)) return String(n.id) === query.slice(1)
    return !query || [n.name,n.hostname,n.os,n.team,'#'+n.id,n.version && 'v'+n.version,...(n.tags??[])]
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
