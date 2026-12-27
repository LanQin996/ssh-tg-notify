import type { Server } from './api'

export const switches = {login:'SSH 登录', offline:'分机离线', recovery:'恢复在线'}
type Switch = keyof typeof switches
type Patch = Partial<Pick<Server, Switch | 'team' | 'tags'>> & {maintenance_minutes?:number}
export type Draft = Record<Switch, 'keep' | 'on' | 'off'> & {
  team?: string
  tags?: string
  minutes?: number
}

export function policyPatch(draft: Draft, original?: Server): Patch {
  const body: Patch = {}
  const bytes = (s:string) => new TextEncoder().encode(s).length
  const team = draft.team?.trim()
  if (team !== undefined && team !== original?.team) {
    if (bytes(team)>64) throw new Error('分组名称最长 64 字节。')
    body.team=team
  }
  if (draft.tags !== undefined) {
    const tags = [...new Set(draft.tags.split(/[,，]/).map(t=>t.trim()).filter(Boolean))]
    if (tags.length>10 || tags.some(t=>bytes(t)>32)) throw new Error('最多 10 个标签，每个最长 32 字节。')
    if (!original || tags.join(',')!==original.tags.join(',')) body.tags=tags
  }
  for (const key of Object.keys(switches) as Switch[]) {
    const enabled = draft[key]==='on'
    if (draft[key]!=='keep' && enabled!==original?.[key]) body[key]=enabled
  }
  if (draft.minutes!==undefined) {
    if (!Number.isInteger(draft.minutes) || draft.minutes<0 || draft.minutes>10080)
      throw new Error('维护时长应为 1 至 10080 分钟的整数。')
    body.maintenance_minutes=draft.minutes
  }
  if (!Object.keys(body).length) throw new Error('请至少修改一项设置。')
  return body
}
