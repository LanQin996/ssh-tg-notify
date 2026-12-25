<script setup lang="ts">
import { computed, ref } from 'vue'
import { AlarmClock, CircleAlert, Clock3, Search, Server as ServerIcon, ShieldCheck } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { clock, type Server } from '@/lib/api'
import { certificateState, matchesNode, type Summary } from '@/lib/appScope'

const props = defineProps<{ nodes: Server[]; summaries: Summary[]; now: number; automatic: boolean }>()
defineEmits<{ manage: [] }>()
const query = ref('')
const labels = { pending: '等待同步', stale: '摘要过期', synced: '已同步', expiring: '即将到期', failed: '存在异常' }
const machines = computed(() => new Map(props.nodes.map(n => [n.id, n])))
const rows = computed(() => props.summaries.map(s => ({
  ...s, machine: machines.value.get(s.id), state: certificateState(s, props.now),
} as const)))
const filters = computed(() => [
  { name: '全部分机', icon: ServerIcon, rows: rows.value },
  { name: '等待同步', icon: Clock3, rows: rows.value.filter(s => s.state === 'pending') },
  { name: '即将到期', icon: AlarmClock, rows: rows.value.filter(s => s.expiring) },
  { name: '存在异常', icon: CircleAlert, rows: rows.value.filter(s => s.failed) },
])
const filter = ref(0)
const visible = computed(() => filters.value[filter.value].rows.filter(s => matchesNode(s.machine, s.id, query.value)))
</script>

<template>
  <Card class="surface min-w-0 gap-0 overflow-hidden py-0">
    <div class="flex flex-wrap items-center justify-between gap-3 p-4 sm:p-5">
      <h2 class="flex items-center gap-2 text-base font-semibold"><ShieldCheck class="size-5" />SSL 证书状态</h2>
      <div v-if="rows.length" class="relative w-full sm:w-64">
        <Search class="form-icon" />
        <Input v-model="query" type="search" class="pl-10" placeholder="搜索分机、分组或 ID" aria-label="搜索证书分机" />
      </div>
    </div>
    <div v-if="!rows.length" class="grid justify-items-center gap-3 border-t px-4 py-10 text-center">
      <ServerIcon class="size-7 text-muted-foreground" />
      <p>{{ automatic ? '等待分机发起配对' : '还没有授权分机' }}</p>
      <p class="text-sm text-muted-foreground">{{ automatic ? '在分机安装 SSL 组件，核对地址后到 DNS 面板确认即可。' : '选择分机后，到 DNS 面板确认配对。' }}</p>
      <p v-if="automatic" class="text-sm text-muted-foreground">两端已安装？在分机执行 <code class="select-all">sudo lanqin-node cert associate</code></p>
      <Button v-else variant="outline" @click="$emit('manage')">选择分机</Button>
    </div>
    <template v-else>
      <div class="grid grid-cols-2 gap-2 px-4 pb-4 sm:grid-cols-4 sm:px-5 sm:pb-5" role="group" aria-label="按分机筛选证书状态">
        <button v-for="(item,i) in filters" :key="item.name" :aria-pressed="filter === i" class="stat" @click="filter = i">
          <span class="flex items-center gap-1.5"><component :is="item.icon" class="size-4" />{{ item.name }}</span>
          <strong :class="{ warn: i === 2 && item.rows.length, 'text-destructive': i === 3 && item.rows.length }">{{ item.rows.length }}</strong>
        </button>
      </div>
      <div v-if="!visible.length" class="flex flex-col items-center gap-2 border-t p-8 text-muted-foreground">
        没有符合条件的分机
        <Button variant="link" @click="filter = 0; query = ''">清除筛选</Button>
      </div>
      <div v-else role="table" aria-label="分机证书摘要">
        <div class="cert-row cert-head" role="row">
          <span role="columnheader">分机</span><span role="columnheader">证书状态</span>
          <span role="columnheader">授权站点</span><span role="columnheader">即将到期</span><span role="columnheader">异常</span><span role="columnheader">最近检查</span>
        </div>
        <div v-for="row in visible" :key="row.id" class="cert-row" role="row">
          <div class="min-w-0" role="cell">
            <p class="truncate font-medium" :title="row.machine?.name">{{ row.machine?.name || '分机' }}</p>
            <p class="truncate text-xs text-muted-foreground">#{{ row.id }}{{ row.machine?.team ? ' · ' + row.machine.team : '' }}</p>
          </div>
          <span role="cell" class="status" :class="row.state">{{ labels[row.state] }}</span>
          <span role="cell"><small>授权站点 </small>{{ row.total ?? '—' }}</span>
          <span role="cell" :class="{ warn: row.expiring }"><small>即将到期 </small>{{ row.total === null ? '—' : row.expiring }}</span>
          <span role="cell" :class="{ 'text-destructive': row.failed }"><small>异常 </small>{{ row.total === null ? '—' : row.failed }}</span>
          <span role="cell" class="text-xs text-muted-foreground"><small>最近检查 </small>{{ row.seen ? clock(row.seen) : '尚未检查' }}</span>
        </div>
      </div>
      <p v-if="filters[1].rows.length" class="border-t bg-muted/30 px-5 py-3 text-xs leading-5 text-muted-foreground">已确认配对的分机会自动同步。若两端都已接入但尚未关联，在分机执行 <code class="select-all">sudo lanqin-node cert associate</code>，无需更换凭据。</p>
    </template>
  </Card>
</template>

<style scoped>
.stat { display:flex; justify-content:space-between; align-items:center; gap:6px; border:1px solid var(--border); padding:12px 16px; border-radius:9px; font-size:13px; color:var(--muted-foreground); }
.stat strong { font-size:21px; font-weight:600; font-variant-numeric:tabular-nums; }
.stat:hover { background:var(--subtle); }
.stat[aria-pressed=true] { color:var(--foreground); border-color:var(--primary); background:var(--muted); }
.cert-row { display:grid; grid-template-columns:minmax(0,2fr) 1.2fr 1fr 1fr .8fr 140px; align-items:center; gap:8px; font-size:13px; padding:14px 20px; border-top:1px solid var(--line); font-variant-numeric:tabular-nums; }
.cert-head { font-size:12px; padding-block:10px; background:var(--subtle); color:var(--muted-foreground); }
.status { display:inline-flex; align-items:center; gap:6px; font-size:12px; }
.status::before { content:''; width:6px; height:6px; border-radius:50%; background:currentColor; }
.synced { color:light-dark(#047857,#6ee7b7); }
.pending, small { color:var(--muted-foreground); }
.warn,.expiring,.stale { color:var(--warn); }
.failed { color:var(--destructive); }
small { display:none; }
@media(max-width:1023px) {
  .stat { padding:10px; font-size:12px; }
  .stat strong { font-size:18px; }
  .cert-row { grid-template-columns:repeat(3,minmax(0,1fr)); padding:14px 16px; }
  .cert-head { display:none; }
  .cert-row>div { grid-column:span 2; }
  .status { justify-self:end; }
  .cert-row>span:last-child { grid-column:1/-1; }
  small { display:inline; font-size:12px; }
}
</style>
