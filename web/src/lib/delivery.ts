export interface Attempt {
  id:number
  at:number
  channel:string
  kind:string
  node:number|null
  code:number
  due:number|null
  attempt:number|null
  retryable:boolean
  batch:boolean
  count:number
  nodes:number[]
}
export interface ChannelStats { channel:string; total:number; success:number }
export interface QueueStats {
  channel:string
  pending:number
  retries:number
  merging:number
  oldest_wait:number|null
  next_retry:number|null
  limited_until:number|null
}

export function queueWait(seconds:number|null) {
  if (seconds===null) return '—'
  if (seconds<60) return seconds+' 秒'
  if (seconds<3600) return Math.floor(seconds/60)+' 分钟'
  return Math.floor(seconds/3600)+' 小时 '+Math.floor(seconds%3600/60)+' 分钟'
}

export function resultLabel(code:number) {
  if (code>=200 && code<300) return '已投递'
  if (code===0) return '网络错误或超时'
  if (code===429) return '请求限流 · 429'
  if (code===401 || code===403) return '认证或权限错误 · '+code
  if (code>=500) return '上游服务异常 · '+code
  return '投递失败 · '+code
}

export function rate(stats:ChannelStats) {
  return stats.total ? (100*stats.success/stats.total).toFixed(1)+'%' : '—'
}

export function reportPath(filters:{channel:string;kind:string;node:string;failed:string},page:number) {
  const params=new URLSearchParams({page:String(page)})
  for(const [key,value] of Object.entries(filters)) if(value) params.set(key,value)
  return 'bot?'+params.toString()
}
