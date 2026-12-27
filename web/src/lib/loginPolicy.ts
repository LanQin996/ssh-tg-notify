import type { LoginOverride, LoginTarget, Server, Settings } from './api'

// The API model is JSON. In particular, never share nested hour pairs with the
// saved state: undo and the dirty check must keep working after an inline edit.
export function cloneSettings(settings: Settings): Settings {
  return JSON.parse(JSON.stringify(settings))
}

export function targetKey(target: LoginTarget) {
  return 'team' in target ? 'team:' + target.team : 'node:' + target.node
}

export function targetLabel(target: LoginTarget) {
  return 'team' in target ? '分组 · ' + target.team : '分机 #' + target.node
}

export function newOverride(target: LoginTarget): LoginOverride {
  return {
    target, new_ip:null, new_user:null, root_password:null, multiple_ips:null, cross_nodes:null,
    trusted:null, unusual:null, quiet:null, merge_minutes:null,
  }
}

export function policyOptions(nodes: Server[], items: LoginOverride[]) {
  const options = new Map<string, { target: LoginTarget; label: string }>()
  const add = (target: LoginTarget, label = targetLabel(target)) => {
    options.set(targetKey(target), { target, label })
  }
  const active = nodes.filter(n => n.status !== 'revoked')
  for (const { team } of active) if (team) add({ team })
  for (const n of active) add({ node:n.id }, '分机 #' + n.id + ' · ' + n.name + (n.team ? ' / ' + n.team : ''))
  // Keep orphaned policies editable after a group rename or node revocation.
  for (const { target } of items) {
    if (!options.has(targetKey(target))) add(target, targetLabel(target) + '（当前无匹配）')
  }
  return options
}

function tooLong(list: string) {
  const value = list.trim()
  return value.split('\n').length > 32 || new TextEncoder().encode(value).length > 1536
}

export function policyError(s: Settings) {
  const hint = '可信地址最多 32 行、1536 字节。'
  if (tooLong(s.login_rules.trusted)) return hint
  for (const item of s.login_overrides) {
    if (item.trusted && tooLong(item.trusted)) return targetLabel(item.target) + '：' + hint
    const minutes = item.merge_minutes
    if (minutes != null && (!Number.isInteger(minutes) || minutes < 0 || minutes > 60)) {
      return targetLabel(item.target) + '：合并窗口应为 0 至 60 分钟的整数。'
    }
  }
  return ''
}
