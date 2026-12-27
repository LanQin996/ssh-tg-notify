<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { Activity, ArrowRight, BellRing, Blocks, ChevronRight, CircleAlert, FileClock, LayoutDashboard, LoaderCircle, LogOut, Menu, PanelLeft, Plus, RefreshCw, Save, Server, ServerOff, Settings2, ShieldCheck, Terminal, UserRoundX, Users, X } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { Separator } from '@/components/ui/separator'
import { api, clock, errorText, type Overview } from '@/lib/api'
import { filterDefaults } from '@/lib/serverList'
import Brand from './Brand.vue'
import ThemeToggle from './ThemeToggle.vue'
import LogTable from './LogTable.vue'
import LoginTrend from './LoginTrend.vue'
import StatePill from './StatePill.vue'
import Servers from './Servers.vue'
import NodeDialog from './NodeDialog.vue'
import VisitorTable from './VisitorTable.vue'
import FeatureSettings from './FeatureSettings.vue'
import NotificationCenter from './NotificationCenter.vue'
import SystemPanel from './SystemPanel.vue'
import Applications from './Applications.vue'

const emit = defineEmits<{ logout: [] }>()
const nav = [
  { key:'overview', text:'运行概览', icon:LayoutDashboard },
  { key:'nodes', text:'分机管理', icon:Server },
  { key:'logs', text:'登录记录', icon:FileClock },
  { key:'bot', text:'通知中心', icon:BellRing },
  { key:'visitors', text:'访客管理', icon:Users },
  { key:'settings', text:'功能设置', icon:Settings2 },
  { key:'apps', text:'关联应用', icon:Blocks },
  { key:'system', text:'系统设置', icon:ShieldCheck },
] as const
type Page = typeof nav[number]['key']
const page = ref<Page>(sessionStorage.getItem('ssh-tg-open-bot') ? 'bot' : location.hash==='#apps' ? 'apps' : 'overview')
sessionStorage.removeItem('ssh-tg-open-bot')
const title = computed(()=>nav.find(n=>n.key===page.value)!.text)
const mobileOpen = ref(false)
const collapsed = ref(false)
const data = ref<Overview>()
const visibleNav = computed(() => nav.filter(n => n.key !== 'visitors' || data.value?.telegram_enabled))
const busy = ref(false)
const error = ref('')
const revision = ref(0)
const nodeDialog = ref<InstanceType<typeof NodeDialog>>()
const visitors = ref<InstanceType<typeof VisitorTable>>()
const settings = ref<InstanceType<typeof FeatureSettings>>()
const descriptions = {
  nodes: '查看连接状态、管理分组与通知',
  logs: '查询 SSH 认证成功事件与 Telegram 投递状态',
  visitors: '查看 Telegram 访客、验证状态和私聊限制',
  settings: '配置机器人私聊、消息过滤与分机通知',
  apps: '配置 LanQin-DNS 授权，查看分机的证书状态',
  bot: '管理 Telegram、扩展渠道与最近的投递记录',
  system: '账户安全、数据保留、备份恢复与操作审计',
}
const serverId = ref('all')
const nodeFilters = ref(filterDefaults())
const nodePage = ref(1)
const fromServers = ref(false)
const delivery = ref('all')
const host = computed(()=>data.value ? new URL(data.value.public_url).host : '')
const servers = computed(()=>data.value?.nodes.filter(n=>n.status!=='revoked') ?? [])
const offline = computed(()=>servers.value.filter(n=>n.status==='offline').length)
const recent = computed(()=>[...servers.value].sort((a,b)=>(b.seen??0)-(a.seen??0)).slice(0,4))
const daily = ref(false)
const series = computed(()=>(daily.value ? data.value?.week : data.value?.trend) ?? [])
const sum = computed(()=>series.value.reduce((s,n)=>s+n,0))
let interval = 0
let seq = 0
async function refresh() {
  const id = ++seq
  busy.value = true
  try {
    const snapshot = await api<Overview>('overview')
    if (id!==seq) return
    data.value = snapshot
    revision.value++
    error.value = ''
  } catch (e) { if (id===seq) error.value = errorText(e) }
  finally { if (id===seq) busy.value = false }
}
function go(target: Page, filter='all', sent='all') {
  serverId.value = target==='logs' ? filter : 'all'
  if (target==='nodes' && !fromServers.value) {
    nodeFilters.value=filterDefaults(filter==='online'||filter==='offline' ? filter : 'all')
    nodePage.value=1
  }
  fromServers.value=target==='logs' && page.value==='nodes'
  delivery.value = sent
  page.value = target
  mobileOpen.value = false
  window.scrollTo({top:0})
}
function handleEscape(e: KeyboardEvent) { if(e.key==='Escape') mobileOpen.value=false }
function nodeUpdated(issued: boolean) {
  if (issued) {nodeFilters.value=filterDefaults();nodePage.value=1}
  void refresh()
}
function resume() { if (!document.hidden) void refresh() }
onMounted(() => {
  void refresh()
  interval = window.setInterval(resume,30000)
  document.addEventListener('visibilitychange',resume)
  window.addEventListener('keydown',handleEscape)
})
onBeforeUnmount(() => {
  clearInterval(interval)
  document.removeEventListener('visibilitychange',resume)
  window.removeEventListener('keydown',handleEscape)
})
</script>

<template>
  <div class="dashboard" :class="{collapsed, 'mobile-open':mobileOpen}">
    <button v-if="mobileOpen" aria-label="关闭菜单" class="menu-mask" @click="mobileOpen=false" />
    <aside class="side-nav overflow-y-auto">
      <div class="brand-row"><Brand/><Button class="ml-auto md:hidden" variant="ghost" size="icon-sm" aria-label="关闭菜单" @click="mobileOpen=false"><X/></Button></div>
      <nav aria-label="总控台">
        <span class="nav-label">工作空间</span>
        <button v-for="n in visibleNav" :key="n.key" :title="n.text" :aria-label="n.text" :aria-current="page===n.key?'page':undefined" :class="{current:page===n.key}" @click="go(n.key)">
          <component :is="n.icon"/><span>{{ n.text }}</span>
        </button>
      </nav>
      <div class="side-bottom">
        <div class="server-identity" :title="host">
          <span class="identity-icon"><Terminal/></span>
          <div class="min-w-0"><strong>总控服务器</strong><p class="truncate">{{ host || '正在连接…' }}</p></div>
        </div>
        <Separator/>
        <div class="admin-row">
          <span class="admin-avatar">A</span><div><strong>管理员</strong><p><ShieldCheck/>已通过双重验证</p></div>
          <Button variant="ghost" size="icon-sm" title="退出登录" aria-label="退出登录" @click="emit('logout')"><LogOut/></Button>
        </div>
      </div>
    </aside>
    <div class="page-frame">
      <header class="topbar">
        <div class="flex items-center gap-3">
          <Button class="hidden md:inline-flex" variant="ghost" size="icon-sm" aria-label="切换侧栏" @click="collapsed=!collapsed"><PanelLeft/></Button>
          <Button class="md:hidden" variant="ghost" size="icon-sm" aria-label="打开菜单" @click="mobileOpen=true"><Menu/></Button>
          <Separator orientation="vertical" class="mr-1 h-4!" />
          <button class="text-muted-foreground" @click="go('overview')">总控台</button><ChevronRight class="size-3.5 text-muted-foreground/60"/><span class="font-medium">{{ title }}</span>
        </div>
        <div class="flex items-center gap-2.5">
          <span class="sync-dot hidden sm:inline-flex" :class="{stale:error}"><i/>{{ error?'同步异常':data?'实时更新':'连接中' }}</span>
          <Separator orientation="vertical" class="mx-1 hidden h-4! sm:block"/>
          <ThemeToggle/>
          <Button v-if="collapsed" class="hidden md:inline-flex" variant="ghost" size="icon-sm" aria-label="退出登录" @click="emit('logout')"><LogOut/></Button>
        </div>
      </header>
      <main class="page-main">
        <button v-if="fromServers" class="flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground" @click="go('nodes')"><ChevronRight class="size-4 rotate-180"/>返回分机列表</button>
        <div class="heading-row">
          <div><h1>{{ title }}</h1><p v-if="page !== 'overview'">{{ descriptions[page] }}</p></div>
          <div class="flex shrink-0 items-center gap-2">
            <span v-if="page==='overview' && data" class="mr-1 hidden text-xs text-muted-foreground tabular-nums lg:inline" title="每 30 秒自动刷新">更新于 {{ clock(data.now).slice(11) }}</span>
            <Button v-if="page==='settings'" type="submit" form="feature-settings" :disabled="!settings?.canSave"><LoaderCircle v-if="settings?.saving" class="animate-spin"/><Save v-else/>保存设置</Button>
            <template v-else>
              <Button variant="outline" class="refresh-btn" size="icon" title="刷新" aria-label="刷新" :disabled="busy" @click="refresh"><RefreshCw :class="{ 'animate-spin':busy }"/></Button>
              <Button v-if="page==='visitors'" @click="visitors?.manualBlock()"><UserRoundX/>按 UID 拉黑</Button>
              <Button v-else-if="page==='overview'||page==='nodes'" @click="nodeDialog?.show('add')"><Plus/>添加分机</Button>
            </template>
          </div>
        </div>
        <div v-if="error" class="error-panel" role="alert"><CircleAlert class="size-4"/>{{ error }}<Button variant="outline" size="sm" @click="refresh">重试</Button></div>
        <p v-if="page==='settings' && data && !data.telegram_enabled" class="mb-4 text-sm text-muted-foreground">Telegram 未启用。可先保存规则，稍后在 <button class="text-primary underline" @click="go('bot')">通知中心</button> 启用。</p>
        <KeepAlive><FeatureSettings v-if="page==='settings'" ref="settings" :nodes="data?.nodes ?? []"/></KeepAlive>
        <NotificationCenter v-if="page==='bot'" :revision="revision" @updated="refresh" @rules="go('settings')"/>
        <SystemPanel v-else-if="page==='system'" :revision="revision" @updated="refresh"/>
        <Applications v-else-if="page==='apps' && data" :nodes="data.nodes" :revision="revision" :now="data.now" @servers="go('nodes')"/>
        <VisitorTable v-else-if="page==='visitors'" ref="visitors" :revision="revision" :now="data?.now ?? Math.floor(Date.now()/1000)"/>
        <template v-else-if="page!=='settings' && !data && !error"><div class="metrics"><Skeleton v-for="i in 4" :key="i" class="h-[124px]"/></div><Skeleton class="h-80"/></template>
        <template v-else-if="page!=='settings' && data">
          <template v-if="page==='overview'">
            <div class="metrics">
              <button class="metric" @click="go('nodes','online')">
                <div><span>在线分机</span><Server class="metric-icon"/></div>
                <strong>{{ data.online }} <small>/ {{ data.total }}</small></strong>
                <p><i class="live-dot"/>{{ data.total ? (100*data.online/data.total).toFixed(0)+'% 在线' : '等待服务器接入' }}</p>
              </button>
              <button class="metric" @click="go('logs')">
                <div><span>今日登录</span><Activity class="metric-icon"/></div>
                <strong>{{ data.today.toLocaleString() }}</strong>
                <p>{{data.ips}} 个来源 IP · {{data.active}} 台活跃分机</p>
              </button>
              <button class="metric" @click="go('nodes','offline')">
                <div><span>离线分机</span><ServerOff class="metric-icon"/></div>
                <strong :class="{warn:offline}">{{ offline }}</strong>
                <p>超过 3 分钟未收到心跳</p>
              </button>
              <button v-if="!data.telegram_enabled" class="metric" @click="go('bot')">
                <div><span>Telegram</span><BellRing class="metric-icon"/></div>
                <strong>未启用</strong>
                <p>前往通知中心配置</p>
              </button>
              <button v-else class="metric" @click="go('logs','all','pending')">
                <div><span>待发送通知</span><BellRing class="metric-icon"/></div>
                <strong :class="{warn:data.waiting || data.status_waiting}">{{ data.waiting + (data.status_waiting ?? 0) }}</strong>
                <p v-if="data.status_waiting === null">状态提醒暂不可用</p>
                <p v-else-if="data.status_waiting">登录 {{ data.waiting }} · 上下线 {{ data.status_waiting }}</p>
                <p v-else>{{data.waiting?'等待合并、投递或重试':'Telegram 队列已清空'}}</p>
              </button>
            </div>
            <div class="split-grid">
              <Card class="surface min-w-0 gap-0 py-0">
                <div class="section-title"><h2>登录趋势</h2><div class="flex gap-1" role="group" aria-label="趋势范围">
                  <Button v-for="(name,i) in ['24 小时','近 7 天']" :key="name" size="xs" :aria-pressed="daily===!!i" :variant="daily===!!i?'secondary':'ghost'" @click="daily=!!i">{{name}}</Button>
                </div></div>
                <div class="chart-key"><i/>SSH 登录 <b>{{ sum.toLocaleString() }}</b> 次<span>UTC+8</span></div>
                <div class="px-5 pt-1 pb-5"><LoginTrend :key="Number(daily)" :trend="series" :daily="daily" :now="data.now"/></div>
              </Card>
              <Card class="surface min-w-0 gap-0 py-0">
                <div class="section-title"><h2>分机状态</h2><Button variant="ghost" class="view-all" size="sm" @click="go('nodes')">查看全部 <ArrowRight/></Button></div>
                <div class="summary-rows">
                  <button v-for="node in recent" :key="node.id" @click="go('logs',String(node.id))">
                    <span class="server-icon"><Server/></span><div class="min-w-0 flex-1"><strong>{{ node.name }}</strong><p>{{ node.os || node.hostname || '尚未接入' }}</p></div>
                    <StatePill :status="node.status"/>
                  </button>
                  <div v-if="!recent.length" class="empty-state"><Server/>还没有分机<Button variant="outline" size="sm" @click="nodeDialog?.show('add')">添加分机</Button></div>
                </div>
              </Card>
            </div>
          </template>
          <Servers v-if="page==='nodes'" v-model:filters="nodeFilters" v-model:page="nodePage" :data="data" @updated="refresh" @add="nodeDialog?.show('add')" @edit="(action,node)=>nodeDialog?.show(action,node)" @logs="id=>go('logs',String(id))"/>
          <LogTable v-else :days="data.days" :compact="page==='overview'" :servers="data.nodes" :revision="revision" :server-id="serverId" :delivery="delivery" @more="go('logs')"/>
        </template>
      </main>
    </div>
    <NodeDialog ref="nodeDialog" :nodes="data?.nodes ?? []" @updated="nodeUpdated"/>
  </div>
</template>
