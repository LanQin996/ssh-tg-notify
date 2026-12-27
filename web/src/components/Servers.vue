<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { Archive, ArrowDownUp, BellOff, Check, ChevronLeft, ChevronRight, Ellipsis, FileClock, Folder, KeyRound, Pencil, Plus, RotateCcw, Search, SearchX, Server, Settings2, Unplug, X } from '@lucide/vue'
import { Card } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger, DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Dialog, DialogContent, DialogTitle, DialogHeader, DialogDescription } from '@/components/ui/dialog'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Select, SelectTrigger, SelectContent, SelectValue, SelectItem } from '@/components/ui/select'
import { ago, clock, labels, type Overview, type Server as Machine } from '@/lib/api'
import { cachedVersion, compareVersion, filterDefaults, fleetSummary, healthIssues, inventoryCsv, paired, serverList, versionLabels, type FleetFilter, type NodeFilter, type NodeFilters } from '@/lib/serverList'
import NodeHealth from './NodeHealth.vue'
import FleetPolicy from './FleetPolicy.vue'
import OutageHistory from './OutageHistory.vue'
import StatePill from './StatePill.vue'

const props = defineProps<{ data: Overview }>()
const filters = defineModel<NodeFilters>('filters', {required:true})
const emit = defineEmits<{
  edit: [kind:'rename'|'revoke'|'pair'|'reconnect', item:Machine]
  add: []
  logs: [id:number]
  updated: []
}>()
const statuses = ['all','online','offline','pending','expired','revoked'] as const
const tabLabels = {all:'当前分机',...labels}
const cache = ref('')
const probing = ref(false)
const target = computed(()=>cache.value || props.data.version)
const fleet = computed(()=>fleetSummary(props.data.nodes,target.value))
const categories = { ...versionLabels, attention:'运行待检查' }
const fleetVisible = computed(()=>['all','online','offline'].includes(filters.value.state))
async function inspectCache() {
  if (probing.value) return
  probing.value=true
  try { cache.value=await cachedVersion() } catch { cache.value='' }
  finally { probing.value=false }
}
onMounted(inspectCache)
function chooseFleet(key:FleetFilter) {
  filters.value.fleet=filters.value.fleet===key?'all':key
}
const list = computed(()=>serverList(props.data.nodes,filters.value,target.value))
const reportRows = computed(()=>list.value.visible.filter(paired))
function exportReport() {
  if (probing.value || !reportRows.value.length) return
  const csv = inventoryCsv(reportRows.value,target.value)
  const link = document.createElement('a')
  const url = URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}))
  link.href=url
  link.download='ssh-tg-nodes-'+props.data.now+'.csv'
  link.click()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}
const counts = computed(()=>list.value.counts)
const tabs = computed(()=>statuses.filter(tab=>tab==='all' || tab==='revoked' || counts.value.all || tab===filters.value.state))
const archive = computed(()=>filters.value.state==='revoked')
const filtered = computed(()=>!!filters.value.search || filters.value.group!=='all' || filters.value.fleet!=='all')
const teams = computed(()=>Array.from(new Set(props.data.nodes.map(n=>n.team).filter(Boolean))).sort())
const page = defineModel<number>('page',{required:true})
const lastSeenRevoked = computed(()=>props.data.nodes.filter(n=>n.status==='revoked').sort((a,b)=>(b.seen??0)-(a.seen??0)||b.id-a.id)[0])
const size = 15
const pages = computed(()=>Math.max(1, Math.ceil(list.value.visible.length/size)))
const rows = computed(()=>list.value.visible.slice((page.value-1)*size,page.value*size))
watch(filters,()=>page.value=1,{deep:true})
watch(pages,n=>{if(page.value>n) page.value=n},{immediate:true})
watch(teams,values=>{
  if (filters.value.group!=='all' && filters.value.group!=='team:' && !values.includes(filters.value.group.slice(5))) filters.value.group='all'
},{immediate:true})
function switchTo(state: NodeFilter) {
  if (archive.value !== (state==='revoked')) filters.value=filterDefaults(state)
  else filters.value.state=state
  if (!fleetVisible.value) filters.value.fleet='all'
}
function waiting(node: Machine){return node.status==='pending'||node.status==='expired'}
function heartbeat(node: Machine){
  if (waiting(node)) return node.status==='pending'?'等待安装':'配对码已失效'
  return node.seen ? ago(node.seen,props.data.now) : '暂无心跳'
}
const selected=ref<Machine>()
const current=computed(()=>props.data.nodes.find(n=>n.id===selected.value?.id))
const saving=ref(false)
const notice=ref('')
const settings=ref(false)
const checked=ref<number[]>([])
const batch=ref<Machine[]>([])
const allOnPage=computed(()=>rows.value.length>0 && rows.value.every(n=>checked.value.includes(n.id)))
watch(filters,()=>checked.value=[],{deep:true})
watch(list,value=>{
  const available=new Set(value.visible.filter(n=>n.status!=='revoked').map(n=>n.id))
  checked.value=checked.value.filter(id=>available.has(id))
})
function togglePage(){
  const ids=new Set(rows.value.map(n=>n.id))
  checked.value=allOnPage.value ? checked.value.filter(id=>!ids.has(id)) : [...new Set([...checked.value,...ids])]
}
function startBatch(){
  batch.value=list.value.visible.filter(n=>checked.value.includes(n.id) && n.status!=='revoked')
  notice.value=''
}
function show(node:Machine, edit=false) {
  notice.value=''
  settings.value=edit || !paired(node)
  selected.value={...node}
}
function saved(team?:string){
  if(team!==undefined && filters.value.group!=='all' && filters.value.group!=='team:'+team) filters.value.group='all'
  notice.value=(selected.value?.name??(batch.value.length+' 台分机'))+' 的设置已保存'
  selected.value=undefined
  batch.value=[]
  checked.value=[]
  emit('updated')
}
</script>
<template>
  <Card class="surface server-list min-w-0 gap-0 overflow-hidden py-0">
    <div v-if="data.nodes.length || filters.state!=='all'" class="filters" :class="{'archive-only':tabs.length===2}" role="group" aria-label="分机状态">
      <button v-for="tab in tabs" :key="tab" :aria-pressed="filters.state===tab" :class="['filter',tab]" @click="switchTo(tab)">
        <Archive v-if="tab==='revoked'" class="size-4"/>
        {{tabLabels[tab]}}<span>{{counts[tab]}}</span>
      </button>
    </div>
    <div v-if="fleetVisible && (fleet.total || filters.fleet!=='all')" class="grid gap-3 border-b bg-muted/20 px-4 py-3">
      <div class="flex flex-wrap items-center justify-between gap-1">
        <strong class="text-sm font-medium">分机版本 · 全部已配对 {{fleet.total}} 台</strong>
        <span class="text-xs text-muted-foreground">{{probing?'正在检查缓存…':(cache?'主控缓存 v':'未读取到缓存，参考主控 v')+target}}
          <Button variant="ghost" size="icon-xs" aria-label="刷新版本基准" :disabled="probing" @click="inspectCache"><RotateCcw :class="{'animate-spin':probing}"/></Button>
        </span>
      </div>
      <div class="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6" role="group" aria-label="按版本或运行状态筛选">
        <button v-for="(title,key) in categories" :key="key" :aria-pressed="filters.fleet===key" class="flex items-center justify-between gap-1 rounded-md border bg-background px-3 py-2 text-xs text-muted-foreground hover:bg-muted aria-pressed:border-primary aria-pressed:text-foreground" @click="chooseFleet(key)">
          {{title}}<strong class="text-sm tabular-nums" :class="{'text-[var(--warn)]':(key==='older'||key==='attention') && fleet.counts[key]}">{{fleet.counts[key]}}</strong>
        </button>
        <Button variant="outline" class="h-auto min-h-9 text-xs" :disabled="probing || !reportRows.length" title="导出所有页中匹配的已配对分机 CSV" @click="exportReport">导出清单 · {{reportRows.length}} 台</Button>
      </div>
      <details v-if="fleet.versions.length" class="text-xs text-muted-foreground">
        <summary class="cursor-pointer">查看版本分布 · {{fleet.versions.length}} 个版本<span v-if="filters.fleet.startsWith('v:')"> · 已选 v{{filters.fleet.slice(2)}}</span></summary>
        <div class="mt-2 flex max-h-32 flex-wrap gap-2 overflow-auto">
          <Button v-for="[v,count] in fleet.versions" :key="v" size="xs" :variant="filters.fleet==='v:'+v?'default':'outline'" :aria-pressed="filters.fleet==='v:'+v" @click="chooseFleet(`v:${v}`)">v{{v}} · {{count}} 台</Button>
        </div>
        <p class="mt-2 leading-5">以主控缓存为基准，不代表线上最新版。运行待检查统计在线分机的队列积压、组件缺失或服务异常。点击分机名称查看详情和升级步骤。</p>
      </details>
    </div>
    <div v-if="counts[filters.state] || filtered" class="toolbar">
      <div class="search-box relative min-w-0">
        <Search class="form-icon"/>
        <Input v-model="filters.search" class="pr-9 pl-10" placeholder="搜索名称、标签、主机名或 ID" aria-label="搜索分机" @keydown.esc="filters.search=''"/>
        <Button v-if="filters.search" variant="ghost" size="icon-xs" aria-label="清空搜索" class="absolute top-1/2 right-2 -translate-y-1/2" @click="filters.search=''"><X/></Button>
      </div>
      <Select v-model="filters.group">
        <SelectTrigger aria-label="筛选分组" class="team-filter min-w-0"><Folder/><SelectValue class="min-w-0 flex-1 truncate"/></SelectTrigger>
        <SelectContent>
          <SelectItem value="all">全部分组</SelectItem>
          <SelectItem value="team:">未分组</SelectItem>
          <SelectItem v-for="name in teams" :key="name" :value="'team:'+name"><span class="max-w-52 truncate">{{name}}</span></SelectItem>
        </SelectContent>
      </Select>
      <Button v-if="filtered" variant="ghost" size="sm" class="reset text-muted-foreground" @click="filters=filterDefaults(filters.state)"><RotateCcw/>重置</Button>
      <span class="result-count text-xs text-muted-foreground" role="status">{{filtered?'匹配 ':'共 '}}{{list.visible.length}} 台</span>
      <Select v-model="filters.sort">
        <SelectTrigger aria-label="分机排序" class="sort-filter"><ArrowDownUp/><SelectValue class="flex-1"/></SelectTrigger>
        <SelectContent>
          <SelectItem value="newest">最新添加</SelectItem>
          <SelectItem value="heartbeat">最近心跳</SelectItem>
          <SelectItem value="name">名称排序</SelectItem>
        </SelectContent>
      </Select>
    </div>
    <div v-if="notice" role="status" class="inline-message"><Check class="size-4 shrink-0"/><span class="min-w-0 flex-1 truncate">{{notice}}</span><Button size="icon-xs" variant="ghost" aria-label="关闭提示" @click="notice=''"><X/></Button></div>
    <div v-if="archive && rows.length" class="inline-message"><Archive class="size-4 shrink-0"/>旧凭据已失效，登录记录仍可查看。重新接入会创建新的分机身份。</div>
    <div v-if="!archive && rows.length" class="inline-message flex-wrap">
      <label class="flex cursor-pointer items-center gap-2">
        <input type="checkbox" :checked="allOnPage" :indeterminate="!allOnPage && rows.some(n=>checked.includes(n.id))" @change="togglePage"/>全选本页
      </label>
      <span role="status">已选 {{checked.length}} 台{{checked.length>100?' · 每批最多 100 台':''}}</span>
      <Button v-if="checked.length" variant="ghost" size="xs" @click="checked=[]">清空</Button>
      <Button class="ml-auto" size="sm" variant="outline" :disabled="!checked.length || checked.length>100" @click="startBatch"><Settings2/>批量设置</Button>
    </div>
    <Table v-if="rows.length" class="server-table">
      <TableHeader><TableRow>
        <TableHead class="identity">分机名称</TableHead><TableHead class="status">状态</TableHead>
        <TableHead class="group-cell">分组</TableHead><TableHead class="system">系统 / 版本</TableHead>
        <TableHead class="heartbeat">最后心跳</TableHead><TableHead class="actions text-right">操作</TableHead>
      </TableRow></TableHeader>
      <TableBody>
        <TableRow v-for="node in rows" :key="node.id">
          <TableCell class="identity">
            <div class="flex items-center gap-2">
            <input v-if="!archive" v-model="checked" type="checkbox" :aria-label="'选择分机：'+node.name" :value="node.id"/>
            <button class="node-name min-w-0" :aria-label="'查看分机详情：'+node.name" @click="show(node)">
              <span class="server-icon"><Server/></span>
              <span class="min-w-0"><strong class="block truncate" :title="node.name">{{node.name}}</strong>
                <small class="meta truncate" :title="node.hostname??undefined">#{{node.id}} · {{node.hostname || '尚未接入'}}</small>
              </span>
            </button>
            </div>
          </TableCell>
          <TableCell class="status">
            <StatePill :status="node.status"/>
            <small v-if="node.maintenance_until" class="mt-1 block text-xs text-[var(--warn)]" :title="'至 '+clock(node.maintenance_until)+'（北京时间）'">维护中</small>
          </TableCell>
          <TableCell class="group-cell">
            <span class="group-name" :class="{'text-muted-foreground':!node.team}" :title="node.team||'未分组'"><Folder class="size-3.5 shrink-0 text-muted-foreground"/><span class="truncate">{{node.team||'未分组'}}</span></span>
            <small v-if="node.tags.length" class="block min-w-0 truncate text-xs text-muted-foreground" :title="node.tags.join(' · ')">{{node.tags.join(' · ')}}</small>
            <small v-if="!node.login && !archive" class="meta flex items-center gap-1"><BellOff class="size-3"/>登录静音</small>
          </TableCell>
          <TableCell class="system">
            <span class="block truncate" :title="node.os??undefined">{{node.os || '—'}}</span>
            <small v-if="!waiting(node)" class="meta truncate">{{node.version?'v'+node.version:'版本未知'}}<span v-if="!archive && compareVersion(node.version,target)==='older'" class="text-[var(--warn)]"> · 低于基准</span></small>
          </TableCell>
          <TableCell class="heartbeat" :title="node.seen?clock(node.seen)+'（北京时间）':undefined">
            <span :class="{'text-muted-foreground':archive||!node.seen}"><span v-if="node.seen" class="beat-label">心跳 · </span>{{heartbeat(node)}}</span>
            <small v-if="node.seen" class="meta">{{clock(node.seen).slice(5,16)}}</small>
            <button v-if="healthIssues(node).length" class="text-xs text-[var(--warn)] underline underline-offset-2" :title="healthIssues(node).join(' · ')" @click="show(node)">运行待检查</button>
          </TableCell>
          <TableCell class="actions">
            <div class="actions-inner">
              <Button v-if="waiting(node)" size="sm" variant="outline" @click="emit('edit','pair',node)"><KeyRound/>重新发码</Button>
              <Button v-else size="sm" variant="ghost" @click="emit('logs',node.id)"><FileClock/>登录记录</Button>
              <Button v-if="archive" size="sm" variant="outline" @click="emit('edit','reconnect',node)"><RotateCcw/>重新接入</Button>
              <template v-else>
                <Button size="sm" variant="outline" @click="show(node,true)"><Settings2/>设置</Button>
                <DropdownMenu>
                  <DropdownMenuTrigger as-child><Button variant="ghost" size="icon-sm" :aria-label="node.name+' 的更多操作'"><Ellipsis/></Button></DropdownMenuTrigger>
                  <DropdownMenuContent align="end" class="w-44">
                    <DropdownMenuItem @select="emit('edit','rename',node)"><Pencil/>重命名</DropdownMenuItem>
                    <DropdownMenuSeparator/><DropdownMenuItem variant="destructive" @select="emit('edit','revoke',node)"><Unplug/>撤销分机</DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </template>
            </div>
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>
    <div v-else-if="filters.state==='all' && !filtered && lastSeenRevoked" class="archive-start">
      <div class="flex items-start gap-3">
        <span class="empty-icon shrink-0"><Archive class="size-5"/></span>
        <div><h2 class="text-base font-semibold">暂无在用分机</h2>
          <p class="mt-1 text-sm text-muted-foreground">已撤销的分机不再上报。你可以查看历史记录，或用新配对码重新接入。</p>
        </div>
      </div>
      <div class="archived-node">
        <button class="node-name min-w-0 flex-1" @click="show(lastSeenRevoked)">
          <span class="server-icon"><Server/></span>
          <span class="min-w-0"><strong class="block truncate">{{lastSeenRevoked.name}}</strong><small class="meta truncate">#{{lastSeenRevoked.id}} · {{lastSeenRevoked.hostname || '尚未接入'}}</small></span>
          <StatePill status="revoked"/>
        </button>
        <div class="actions-inner">
          <Button size="sm" variant="ghost" @click="emit('logs',lastSeenRevoked.id)"><FileClock/>登录记录</Button>
          <Button size="sm" @click="emit('edit','reconnect',lastSeenRevoked)"><RotateCcw/>重新接入</Button>
        </div>
      </div>
      <button v-if="counts.revoked>1" class="text-sm underline underline-offset-4" @click="switchTo('revoked')">查看全部 {{counts.revoked}} 台已撤销分机</button>
    </div>
    <div v-else class="node-empty">
      <span class="empty-icon"><SearchX v-if="filtered"/><Archive v-else-if="archive"/><Server v-else/></span>
      <template v-if="filtered">
        <h2>没有匹配的分机</h2><p>试试其他名称、编号或分组。</p>
        <Button variant="outline" size="sm" @click="filters=filterDefaults(filters.state)"><RotateCcw/>清空筛选</Button>
      </template>
      <template v-else-if="filters.state==='all'">
        <h2>接入第一台服务器</h2>
        <p>添加分机并复制安装命令，在目标服务器运行后，即可在这里查看连接状态。</p>
        <Button size="sm" @click="emit('add')"><Plus/>添加分机</Button>
      </template>
      <template v-else>
        <h2>{{archive?'暂无撤销记录':'暂无'+labels[filters.state]+'分机'}}</h2>
        <Button variant="outline" size="sm" @click="switchTo('all')">返回当前分机</Button>
      </template>
    </div>
    <div v-if="pages>1" class="page-controls">
      <span>第 {{page}} / {{pages}} 页</span>
      <div class="flex gap-2"><Button size="icon-sm" variant="outline" :disabled="page===1" aria-label="上一页" @click="page--"><ChevronLeft/></Button><Button size="icon-sm" variant="outline" aria-label="下一页" :disabled="page===pages" @click="page++"><ChevronRight/></Button></div>
    </div>
  </Card>
  <Dialog :open="!!selected" @update:open="!$event && !saving && (selected=undefined)">
    <DialogContent v-if="selected && current" class="max-h-[90dvh] min-w-0 grid-cols-[minmax(0,1fr)] gap-4 overflow-y-auto p-5 sm:max-w-[520px] sm:p-6" :show-close-button="!saving">
      <DialogHeader class="text-left">
        <DialogTitle class="flex min-w-0 items-center gap-2 pr-6"><span class="truncate">{{current.name}}</span><StatePill :status="current.status"/></DialogTitle>
        <DialogDescription>分机 #{{current.id}} · {{current.status==='revoked'?'历史信息':'分机详情与通知设置'}}</DialogDescription>
      </DialogHeader>
      <div v-if="paired(current)" class="grid grid-cols-2 gap-1 rounded-lg bg-muted p-1" role="group" aria-label="分机详情与设置">
        <Button v-for="(label,i) in ['运行详情','分组与通知']" :key="label" size="sm" :variant="settings===!!i?'outline':'ghost'" :aria-pressed="settings===!!i" :disabled="saving" @click="settings=!!i">{{label}}</Button>
      </div>
      <dl class="detail-list text-sm">
        <dt>主机名</dt><dd>{{current.hostname||'尚未接入'}}</dd>
        <dt>操作系统</dt><dd>{{current.os||'—'}}</dd>
        <dt>分机版本</dt><dd>{{current.version?'v'+current.version:'暂无上报'}} · 主控 v{{data.version}}</dd>
        <dt>最后心跳</dt><dd>{{current.seen?clock(current.seen)+'（北京时间）':heartbeat(current)}}</dd>
        <template v-if="current.status==='revoked' || !settings"><dt>{{current.status==='revoked'?'原分组':'所属分组'}}</dt><dd>{{current.team||'未分组'}}</dd></template>
        <template v-if="current.tags.length && (!settings || current.status==='revoked')"><dt>标签</dt><dd class="break-words">{{current.tags.join(' · ')}}</dd></template>
        <template v-if="current.maintenance_until"><dt>维护中</dt><dd class="text-[var(--warn)]">至 {{clock(current.maintenance_until)}}（北京时间）</dd></template>
      </dl>
      <OutageHistory v-if="!waiting(current) && (!settings || current.status==='revoked')" :key="current.id" :id="current.id"/>
      <NodeHealth v-if="paired(current) && !settings" :node="current" :limit="data.queue_limit" :now="data.now" :target="target" :cached="!!cache" @logs="emit('logs',current.id)"/>
      <template v-else-if="current.status==='revoked'">
        <p class="text-sm text-muted-foreground">旧凭据已失效，重新接入不会恢复旧身份。</p>
        <Button variant="outline" @click="selected=undefined">关闭</Button>
      </template>
      <FleetPolicy v-if="current.status!=='revoked'" v-show="settings" v-model:saving="saving" :original="selected" :ids="[selected.id]" :teams="teams" @cancel="selected=undefined" @saved="saved"/>
    </DialogContent>
  </Dialog>
  <Dialog :open="!!batch.length" @update:open="!$event && !saving && (batch=[])">
    <DialogContent v-if="batch.length" class="max-h-[90dvh] grid-cols-[minmax(0,1fr)] overflow-y-auto" :show-close-button="!saving">
      <DialogHeader class="text-left">
        <DialogTitle>批量设置 · {{batch.length}} 台分机</DialogTitle>
        <DialogDescription>只更新指定项。若有分机失效，整批均不生效。</DialogDescription>
      </DialogHeader>
      <div class="max-h-24 overflow-y-auto text-xs break-all text-muted-foreground">{{batch.map(n=>'#'+n.id+' '+n.name).join('、')}}</div>
      <FleetPolicy v-model:saving="saving" :ids="batch.map(n=>n.id)" :teams="teams" @cancel="batch=[]" @saved="saved"/>
    </DialogContent>
  </Dialog>
</template>

<style scoped>
.server-list { container-type:inline-size; --online:#087650; }
:global(.dark .server-list) { --online:#52d6a2; }
.archive-start { padding:24px; }
.archived-node { display:flex;align-items:center;gap:16px;padding:16px;margin-block:20px 0;border:1px solid var(--line);border-radius:10px;background:var(--subtle); }
.archive-start>button { margin-top:16px; }
.beat-label { display:none; }
.filters,.filter,.toolbar,.inline-message,.node-name,.group-name,.actions-inner { display:flex;align-items:center; }
.filters { padding:0 18px;gap:20px;border-bottom:1px solid var(--border); }
.filter { position:relative;gap:7px;min-height:52px;font-size:13px;white-space:nowrap;color:var(--muted-foreground); }
.filter:hover,.filter[aria-pressed=true] { color:var(--foreground); }
.filter[aria-pressed=true] { font-weight:600; }
.filter[aria-pressed=true]::after { content:'';height:2px;position:absolute;bottom:-1px;inset-inline:0;background:currentColor; }
.filter span { background:var(--muted);border-radius:6px;min-width:21px;padding:1px 6px;font-size:12px;font-weight:500;font-variant-numeric:tabular-nums; }
.filter[aria-pressed=true] span { background:var(--primary);color:var(--primary-fg); }
.filter.revoked { margin-left:auto; }
.filter.online::before,.filter.offline::before { content:'';width:6px;height:6px;border-radius:50%;background:var(--online); }
.filter.offline::before { background:var(--destructive); }
.toolbar { gap:10px;padding:16px 18px; }
.search-box { flex:1 1 300px;max-width:350px; }
.team-filter { width:145px; }
.result-count { margin-left:auto;white-space:nowrap; }
.sort-filter { min-width:128px; }
.inline-message { gap:8px;background:var(--subtle);font-size:12px;line-height:1.65;padding:10px 18px;border-top:1px solid var(--line);color:var(--muted-foreground); }
.server-list :deep(.server-table) { table-layout:fixed; }
.server-list :deep(.server-table th),.server-list :deep(.server-table td) { padding:12px; }
.server-list :deep(.server-table th) { padding-block:8px; }
.server-list :deep(.server-table .identity) { padding-left:18px; }
.server-list :deep(.server-table .actions) { padding-right:18px; }
.server-list :deep(.server-table tr:last-child) { border-bottom:0; }
.server-list :deep(.state-pill.online) { background:color-mix(in srgb,var(--online) 9%,transparent);color:var(--online); }
.identity { width:27%; }
.status { width:106px; }
.group-cell { width:14%; }
.heartbeat { width:126px; font-variant-numeric:tabular-nums; }
.actions { width:240px; }
.actions-inner { justify-content:flex-end;gap:5px; }
.actions-inner button { font-size:13px; }
.group-name { gap:5px; }
.node-name { width:100%;gap:11px;text-align:left; }
.node-name strong { font-size:14px;font-weight:550; }
.node-name:hover strong { text-decoration:underline;text-underline-offset:3px; }
.meta { display:block;font-size:12px;color:var(--muted-foreground);margin-top:3px; }
.group-cell .meta { display:flex; }
.node-empty { display:grid;justify-items:center;gap:12px;text-align:center;padding:52px 18px 58px;color:var(--muted-foreground);font-size:13px; }
.empty-icon { display:grid;place-items:center;width:46px;height:46px;border:1px solid var(--border);border-radius:13px;background:var(--subtle);box-shadow:var(--lift); }
.node-empty h2 { font-weight:600;color:var(--foreground);font-size:16px; }
.node-empty p { max-width:36ch;line-height:1.75;margin:-6px 0 6px; }
@container (max-width: 990px) {
  .identity { width:24%; }
  .group-cell { width:13%; }
  .status { width:90px; }
  .heartbeat { width:105px; }
  .actions { width:204px; }
  .server-list :deep(.server-table th),.server-list :deep(.server-table td) { padding-inline:7px; }
  .actions-inner button { font-size:12px;padding-inline:8px; }
  .actions-inner :deep(svg) { width:14px; }
  .actions-inner { gap:3px; }
  .filters { gap:14px; }
}
@container (max-width: 795px) {
  .toolbar { flex-wrap:wrap;padding:12px;gap:8px; }
  .search-box { max-width:none;flex:1 1 220px; }
  .team-filter { width:130px; }
  .server-list :deep(.server-table thead) { display:none; }
  .server-list :deep(.server-table),.server-list :deep(.server-table tbody) { display:block; }
  .server-list :deep(.server-table tbody tr) { display:grid;grid-template-columns:minmax(0,1fr) auto;grid-template-areas:'identity status' 'system heartbeat' 'group actions';gap:10px 8px;align-items:center;padding:16px;border:0;border-top:1px solid var(--line); }
  .server-list :deep(.server-table tbody tr td[data-slot]) { display:block;width:auto;min-width:0;padding:0;white-space:nowrap; }
  .beat-label { display:inline; }
  .identity { grid-area:identity; }
  .status { grid-area:status;justify-self:end; }
  .group-cell { grid-area:group;font-size:12px; }
  .system { grid-area:system;font-size:12px;color:var(--muted-foreground); }
  .heartbeat { grid-area:heartbeat;text-align:right;font-size:12px; }
  .actions { grid-area:actions; }
  .actions-inner button { height:34px; }
  .meta { font-size:11px; }
  .filters { padding-inline:12px;gap:12px; }
}
@container (max-width: 635px) {
  .filters { display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:4px;padding:9px; }
  .filters.archive-only { grid-template-columns:repeat(2,minmax(0,1fr)); }
  .filter { justify-content:center;min-height:36px;font-size:12px;gap:4px;border-radius:7px; }
  .filter.revoked { margin:0; }
  .filter[aria-pressed=true] { background:var(--muted); }
  .filter[aria-pressed=true]::after,.filter.revoked svg { display:none; }
  .filter span { font-size:11px;padding-inline:4px;min-width:18px; }
  .search-box { flex:1 0 100%; }
  .team-filter,.sort-filter { flex:1 1 40%;width:0;min-width:0; }
  .result-count { margin:0;order:3; }
  .reset { order:4;margin-left:auto; }
  .toolbar:not(:has(.reset)) .result-count { display:none; }
  .server-list :deep(.server-table tbody tr) { padding:14px;grid-template-columns:minmax(0,1fr) minmax(0,auto);grid-template-areas:'identity status' 'system heartbeat' 'group group' 'actions actions';gap:9px; }
  .server-list :deep(.server-table tbody tr td.group-cell[data-slot]) { display:flex;gap:10px;align-items:center; }
  .archive-start { padding:16px; }
  .archive-start .empty-icon { display:none; }
  .archived-node { display:grid;grid-template-columns:minmax(0,1fr);padding:13px;gap:10px; }
  .archived-node .node-name { justify-content:start; }
  .archived-node .node-name :deep(.state-pill) { margin-left:auto; }
  .group-name { min-width:0; }
  .group-cell .meta { flex-shrink:0;margin:0; }
  .actions-inner { border-top:1px solid var(--line);padding-top:10px;gap:8px; }
  .actions-inner button:not([aria-haspopup]) { flex:1; }
  .actions-inner button { border:1px solid var(--border);height:36px; }
  .node-empty { padding-block:36px; }
}
</style>
