import type { Summary } from './appScope'

export type UnitState = 'active' | 'inactive' | 'failed' | 'unknown'
export interface NodeHealth {
  queued: number
  evicted: number
  cli: boolean | null
  cert: boolean | null
  helper: boolean | null
  fail2ban: boolean | null
  timer: UnitState
  socket: UnitState
  jail_service: UnitState
}
export type NodeState = 'online' | 'offline' | 'pending' | 'expired' | 'revoked'
export interface Server {
  id: number
  name: string
  hostname: string | null
  os: string | null
  seen: number | null
  status: NodeState
  team: string
  tags: string[]
  maintenance_until: number | null
  version: string | null
  previous_version: string | null
  version_changed: number | null
  health: NodeHealth | null
  last_login: number | null
  cert: Summary | null
  cert_pending_until: number | null
  login: boolean
  offline: boolean
  recovery: boolean
}
export interface Overview {
  now: number
  queue_limit: number
  public_url: string
  telegram_enabled: boolean
  online: number
  total: number
  waiting: number
  status_waiting?: number | null
  today: number
  ips: number
  active: number
  days: number
  version: string
  trend: number[]
  week: number[]
  nodes: Server[]
}
export interface Login {
  id: number
  node: number
  name: string
  user: string
  ip: string
  port: number
  method: string
  occurred: number
  offset: number
  sent: boolean
  skipped: boolean
  risk: 'normal' | 'unknown' | 'low' | 'medium' | 'high'
  reason: string
  quiet: boolean
  merged_into: number | null
}
export interface Logs { total: number; items: Login[]; flagged:number|null; ips:number|null; users:number|null }
export interface Pair {
  id: number
  code: string
  public_url: string
  expires: number
  install_command?: string
  hardening?: boolean
}
export interface Session { authenticated: boolean; site_key: string; setup?: boolean }
export type LoginTarget = { team: string } | { node: number }
export type LoginFlag = 'new_ip' | 'new_user' | 'root_password' | 'multiple_ips' | 'cross_nodes'
export type LoginOverride = Record<LoginFlag, boolean | null> & {
  target: LoginTarget
  trusted: string | null
  unusual: [number, number] | null
  quiet: [number, number] | null
  merge_minutes: number | null
}
export interface Settings {
  chat_enabled: boolean
  welcome: string
  verify_hours: 1 | 24 | 168
  max_per_minute: number
  dedup_seconds: number
  allow_media: boolean
  protect_content: boolean
  status_alerts: boolean
  login_alerts: boolean
  login_overrides: LoginOverride[]
  login_rules: {
    new_ip:boolean
    new_user:boolean
    root_password:boolean
    multiple_ips:boolean
    cross_nodes:boolean
    trusted:string
    merge_minutes:number
    quiet_start:number
    quiet_end:number
    unusual_start:number
    unusual_end:number
  }
  offline_alerts: boolean
  recovery_alerts: boolean
  channels: string[]
  display: {
    mini_app: boolean
    short_name: string
    smart: boolean
    minutes: number
    nickname: boolean
    username: boolean
    tgid: boolean
    reply_hint: boolean
  }
}
export type VisitorState = 'normal' | 'muted' | 'blocked'
export type Moderation = 'mute_1h' | 'mute_24h' | 'mute_7d' | 'block' | 'clear'
export interface Visitor {
  id: number
  last_seen: number | null
  received: number
  verified_until: number | null
  status: VisitorState
  muted_until: number | null
}
export interface Visitors { total: number; items: Visitor[] }
export const labels: Record<NodeState, string> = {
  online: '在线', offline: '离线', pending: '待配对', expired: '已过期', revoked: '已撤销',
}
export const methods: Record<string,string> = {
  password: '密码', publickey: 'SSH 密钥', 'keyboard-interactive/pam': 'PAM',
}
export function clock(unix: number, offset = 28800) {
  return new Date((unix + offset) * 1000).toISOString().slice(0, 19).replace('T', ' ')
}
export function ago(unix: number|null, now: number) {
  if (!unix) return '暂无心跳'
  const sec = Math.max(0, now - unix)
  if (sec < 60) return sec < 3 ? '刚刚' : sec + ' 秒前'
  if (sec < 3600) return Math.floor(sec / 60) + ' 分钟前'
  if (sec < 86400) return Math.floor(sec / 3600) + ' 小时前'
  return Math.floor(sec / 86400) + ' 天前'
}
export async function api<T>(path: string, body?: object): Promise<T> {
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), path==='bot'||path==='system' ? 60000 : 20000)
  try {
    const response = await fetch('/ui-api/' + path, {
      method: body ? 'POST' : 'GET', credentials: 'same-origin', cache: 'no-store',
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    })
    if (response.status === 401 && path !== 'login') window.dispatchEvent(new Event('session-ended'))
    const data = await response.json().catch(() => null)
    if (!response.ok || !data) throw new Error(data?.error || '总控返回异常，请检查反向代理配置。')
    return data as T
  } catch (e) {
    if (controller.signal.aborted) throw new Error('请求超时，请重试。')
    if (e instanceof TypeError) throw new Error('无法连接总控，请检查网络。')
    throw e
  } finally { clearTimeout(timeout) }
}
export function errorText(e: unknown) { return e instanceof Error ? e.message : '操作失败，请重试。' }
