<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { ArrowRight, CheckCheck, ChevronLeft, ChevronRight, Clock3, FileClock, KeyRound, LockKeyhole, RotateCcw, Search, X } from '@lucide/vue'
import { Card } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Dialog, DialogContent, DialogTitle, DialogHeader, DialogDescription } from '@/components/ui/dialog'
import { Select, SelectContent, SelectTrigger, SelectItem, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, clock, errorText, methods, type Login, type Logs, type Server } from '@/lib/api'

const props = defineProps<{ days: number; compact: boolean; servers: Server[]; revision: number; serverId: string; delivery: string }>()
const emit = defineEmits<{ more: [] }>()
const limit = computed(() => props.compact ? 5 : 12)
const defaults = () => ({ node: 'all', user: '', ip: '', days: String(props.days), delivery: 'all', flagged:'' })
const exporting=ref(false)
const filters = reactive(defaults())
const applied = ref(defaults())
const page = ref(1)
const records = ref<Logs>({ total: 0, items: [], flagged:0, ips:0, users:0 })
const pages = computed(() => Math.max(1, Math.ceil(records.value.total / limit.value)))
const busy = ref(false)
const error = ref('')
const selected = ref<Login>()
const riskLabels = { normal:'正常', unknown:'异常（未分级）', low:'低风险', medium:'中风险', high:'高风险' } as const
const deliveryLabel = (row: Login) => row.quiet ? '免打扰' : (row.merged_into ? '合并·' : '')+(row.skipped ? '仅记录' : row.sent ? '已发送' : '待发送')
let seq = 0
function reset() { Object.assign(filters, defaults()); apply() }
function apply() { page.value=1; applied.value = { ...filters }; void load() }
function query() {
  const params = new URLSearchParams({ page: String(page.value), limit: String(limit.value) })
  if(props.compact) params.set('summary','false')
  for (const [field, val] of Object.entries(applied.value)) {
    if (val.trim() && (val !== 'all' || field==='user')) params.set(field, val.trim())
  }
  return params
}
function csv(value:string|number) {
  const text=String(value)
  const safe=/^[=+@-]/.test(text.trimStart()) ? "'"+text : text
  return '"'+safe.replaceAll('"','""')+'"'
}
async function download(){
  exporting.value=true;error.value=''
  try{
    const snapshot=await api<Logs>('logs?export=true&'+query())
    if(snapshot.total>10000)throw Error('单次最多导出 10,000 条，请缩小筛选范围。')
    const lines=snapshot.items.map(row=>[row.id,row.name,row.user,row.ip,row.port,row.method,clock(row.occurred),deliveryLabel(row),row.reason,row.merged_into??'',riskLabels[row.risk]].map(csv).join(','))
    const url=URL.createObjectURL(new Blob(['\ufeff编号,分机,用户,IP,端口,认证方式,北京时间,Telegram 投递,异常原因,合并至编号,风险等级\r\n', lines.join('\r\n')],{type:'text/csv;charset=utf-8'}))
    const link=document.createElement('a'); link.href=url;link.download='ssh-logins.csv';link.click()
    setTimeout(()=>URL.revokeObjectURL(url),1000)
  }catch(e){error.value=errorText(e)}finally{exporting.value=false}
}
async function load() {
  const id = ++seq
  const params=query()
  busy.value = true
  try {
    const data = await api<Logs>('logs?' + params)
    if (id !== seq) return
    records.value = data
    error.value = ''
    if (page.value > pages.value) {page.value=pages.value; void load()}
  } catch (e) { if (id === seq) error.value = errorText(e) }
  finally { if (id === seq) busy.value = false }
}
watch(() => [props.serverId,props.delivery,props.compact,props.days], () => {
  Object.assign(filters, defaults(), { node:props.serverId, delivery:props.delivery }); apply()
}, { immediate: true })
watch(() => props.revision, load)
function move(by: number) { page.value += by; void load() }
function zone(seconds: number) {
  const minutes = Math.abs(Math.trunc(seconds / 60))
  return 'UTC' + (seconds<0?'-':'+') + String(Math.floor(minutes/60)).padStart(2,'0') + ':' + String(minutes%60).padStart(2,'0')
}
</script>

<template>
  <Card class="surface logs gap-0 overflow-hidden py-0">
    <div class="section-title">
      <h2>{{ compact ? '最近登录' : '登录明细' }}</h2>
      <Button v-if="compact" variant="ghost" class="view-all" size="sm" @click="emit('more')">查看全部 <ArrowRight /></Button>
      <div v-else class="flex items-center gap-3"><span class="hidden text-xs text-muted-foreground sm:block">保留最近 {{days}} 天 · 北京时间</span><Button variant="outline" size="sm" :disabled="busy||exporting||!records.total" @click="download">{{exporting?'导出中…':'导出 CSV'}}</Button></div>
    </div>
    <form v-if="!compact" class="filter-form" @submit.prevent="apply">
      <Select v-model="filters.node"><SelectTrigger aria-label="筛选分机" class="w-full min-w-0"><SelectValue/></SelectTrigger>
        <SelectContent><SelectItem value="all">全部分机</SelectItem><SelectItem v-for="n in servers" :key="n.id" :value="String(n.id)">{{ n.name }}</SelectItem></SelectContent>
      </Select>
      <Input v-model="filters.user" placeholder="登录用户" aria-label="登录用户"/>
      <Input v-model="filters.ip" placeholder="来源 IP" aria-label="来源 IP"/>
      <Select v-model="filters.days"><SelectTrigger aria-label="时间范围" class="w-full"><SelectValue/></SelectTrigger>
        <SelectContent><SelectItem v-for="n in [1,3,7,14,30,90,180].filter(n=>n<=days)" :key="n" :value="String(n)">最近 {{ n }} 天</SelectItem></SelectContent>
      </Select>
      <Select v-model="filters.delivery"><SelectTrigger aria-label="投递状态" class="w-full"><SelectValue/></SelectTrigger>
        <SelectContent><SelectItem value="all">全部投递</SelectItem><SelectItem value="sent">已发送</SelectItem><SelectItem value="pending">待发送</SelectItem><SelectItem value="skipped">仅记录</SelectItem></SelectContent>
      </Select>
      <div class="flex gap-2"><Button :disabled="busy"><Search />查询</Button><Button type="button" aria-label="重置筛选" title="重置筛选" variant="outline" size="icon" @click="reset"><RotateCcw /></Button></div>
      <div class="col-span-full flex flex-wrap items-center justify-between gap-2 pt-1 text-xs text-muted-foreground">
        <label class="flex cursor-pointer items-center gap-2 text-foreground"><input v-model="filters.flagged" type="checkbox" true-value="true" false-value="" @change="apply"/>只看异常登录</label>
        <span role="status">匹配 {{records.total}} 条 · {{records.users}} 个用户 · {{records.ips}} 个 IP · <strong :class="{'text-destructive':records.flagged}">{{records.flagged}} 条异常</strong></span>
      </div>
    </form>
    <p v-if="error" role="alert" class="flex items-center gap-2 px-5 pb-4 text-sm text-destructive"><X class="size-4"/>{{ error }}<Button variant="outline" size="sm" @click="load">重试</Button></p>
    <Table :aria-busy="busy" class="log-table">
      <TableHeader><TableRow>
        <TableHead>分机名称</TableHead><TableHead class="hidden sm:table-cell">登录用户</TableHead><TableHead>来源 IP</TableHead>
        <TableHead class="hidden lg:table-cell">认证方式</TableHead><TableHead class="hidden md:table-cell">登录时间</TableHead><TableHead>Telegram</TableHead>
      </TableRow></TableHeader>
      <TableBody>
        <TableRow v-for="row in records.items" :key="row.id" class="click-row" tabindex="0" @click="selected=row" @keydown.enter="selected=row">
          <TableCell><span class="block max-w-[170px] truncate font-medium">{{ row.name }}</span>
            <small v-if="row.reason" :title="row.reason" class="block max-w-[150px] truncate text-xs"
              :class="row.risk==='high'?'text-destructive':row.risk==='medium'?'text-[var(--warn)]':'text-muted-foreground'">{{ riskLabels[row.risk] }} · {{row.reason}}</small>
            <small class="cell-sub sm:hidden">{{ row.user }}</small>
          </TableCell>
          <TableCell class="hidden sm:table-cell"><span class="user-tag">{{ row.user }}</span></TableCell>
          <TableCell><span class="ip-address" :title="row.ip">{{ row.ip }}</span><small class="cell-sub md:hidden">{{ clock(row.occurred).slice(5) }}</small></TableCell>
          <TableCell class="hidden lg:table-cell"><span class="flex items-center gap-1.5 text-muted-foreground"><component :is="row.method==='publickey'?KeyRound:LockKeyhole" class="size-[14px]"/>{{ methods[row.method] ?? row.method }}</span></TableCell>
          <TableCell class="hidden text-muted-foreground tabular-nums md:table-cell">{{ clock(row.occurred).slice(compact?5:0) }}</TableCell>
          <TableCell><span class="delivery" :class="{ pending:!row.sent && !row.skipped }"><FileClock v-if="row.skipped"/><CheckCheck v-else-if="row.sent"/><Clock3 v-else/>{{ deliveryLabel(row) }}</span></TableCell>
        </TableRow>
      </TableBody>
    </Table>
    <div v-if="records.items.length===0" class="empty-state"><FileClock/>{{ busy ? '正在查询…' : '暂无符合条件的登录记录' }}</div>
    <div v-if="!compact" class="page-controls">
      <span>共 {{ records.total }} 条</span>
      <div class="flex items-center gap-3"><Button aria-label="上一页" size="icon-sm" variant="outline" :disabled="page<=1||busy" @click="move(-1)"><ChevronLeft/></Button>
      <span>{{ page }} / {{ pages }}</span><Button aria-label="下一页" size="icon-sm" variant="outline" :disabled="page>=pages||busy" @click="move(1)"><ChevronRight/></Button></div>
    </div>
  </Card>
  <Dialog :open="!!selected" @update:open="!$event && (selected=undefined)">
    <DialogContent v-if="selected" class="sm:max-w-[430px]">
      <DialogHeader><DialogTitle>SSH 登录详情</DialogTitle><DialogDescription>记录 #{{ selected.id }} · {{ selected.name }}</DialogDescription></DialogHeader>
      <dl class="detail-list">
        <dt>登录用户</dt><dd>{{ selected.user }}</dd><dt>来源 IP</dt><dd>{{ selected.ip }}</dd><dt>来源端口</dt><dd>{{ selected.port }}</dd>
        <dt>认证方式</dt><dd>{{ methods[selected.method] ?? selected.method }}</dd>
        <dt>服务器时间</dt><dd>{{ clock(selected.occurred, selected.offset) }}<br>{{ zone(selected.offset) }}</dd>
        <dt>通知状态</dt><dd>{{ deliveryLabel(selected) }}</dd>
        <dt>风险等级</dt><dd>{{riskLabels[selected.risk]}}</dd>
        <template v-if="selected.reason"><dt>异常原因</dt><dd class="text-destructive">{{selected.reason}}</dd></template>
        <template v-if="selected.merged_into"><dt>合并至</dt><dd>记录 #{{selected.merged_into}}</dd></template>
      </dl>
    </DialogContent>
  </Dialog>
</template>
