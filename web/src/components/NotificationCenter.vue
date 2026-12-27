<script setup lang="ts">
import { ref, reactive, watch } from 'vue'
import { Bot, Radio, Send, SlidersHorizontal } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { queueWait, rate, reportPath, resultLabel, type Attempt, type ChannelStats, type QueueStats } from '@/lib/delivery'
import { api, clock, errorText } from '@/lib/api'
import MessageRoutes, { type RouteState } from './MessageRoutes.vue'
interface Info {
  routing?: RouteState
  state:string; username:string|null; configured:boolean; paused:boolean; admin_id:number; chat_id:string
  checked:number|null; last:number|null; issue:number|null; channels:string[]; extra_pending:number
  events:Attempt[]; stats:ChannelStats[]; queues:QueueStats[]; more:boolean
}
const props=defineProps<{revision:number}>()
const emit=defineEmits<{updated:[];rules:[]}>()
const info=ref<Info>()
const editing=ref(false)
const replacingToken=ref(false)
const busy=ref(false)
const error=ref('')
const success=ref('')
const code=ref('')
const form=reactive({bot_token:'',admin_id:'',chat_id:''})
const page=ref(1)
const filters=reactive({channel:'',kind:'',node:'',failed:''})
const selected=ref<{channel:string;id?:number}>()
const confirmCode=ref('')
const operationError=ref('')
const loading=ref(false)
function open(channel:string,id?:number) {
  confirmCode.value=operationError.value=''
  selected.value={channel,id}
}
async function perform(){
  const op=selected.value
  if(!op || busy.value || !/^\d{6}$/.test(confirmCode.value))return
  busy.value=true
  error.value=success.value=operationError.value=''
  try{
    const result=await api<{code:number}>('bot',op.id
      ? {action:'retry',code:confirmCode.value,history_id:op.id}
      : {action:'test_channel',code:confirmCode.value,channel:op.channel})
    selected.value=undefined
    if(op.id)success.value='已将投递 #'+op.id+' 提前到下一轮处理，实际结果请查看投递记录。'
    else if(result.code>=200&&result.code<300)success.value=op.channel+' 测试消息已投递。'
    else error.value=op.channel+' 测试失败：'+resultLabel(result.code)
    await load()
  }catch(e){operationError.value=errorText(e)}
  finally{busy.value=false;confirmCode.value=''}
}
let revision=0
async function load(){
  const id=++revision
  loading.value=true
  try {
    const data=await api<Info>(reportPath(filters,page.value))
    if(id!==revision)return
    if(!info.value)editing.value=!data.configured
    info.value=data
  }catch(e){if(id===revision)error.value=errorText(e)}
  finally{if(id===revision)loading.value=false}
}
function move(next:number){page.value=next;void load()}
watch(filters,()=>move(1))
watch(()=>props.revision,load,{immediate:true})
function edit(value:boolean){
  replacingToken.value=false
  form.bot_token='';form.admin_id=String(info.value?.admin_id||'');form.chat_id=info.value?.chat_id||''
  code.value='';editing.value=value;error.value=success.value=''
}
async function submit(action:'save'|'test'|'pause'|'resume'){
  if(!info.value||busy.value)return
  const token=(!info.value.configured||replacingToken.value) ? form.bot_token.trim() : ''
  if(editing.value&&!info.value.configured&&!token){error.value='首次绑定机器人需要填写 Bot Token。';return}
  if(editing.value&&!form.admin_id){error.value='请输入管理员 ID。';return}
  if((action==='pause'||action==='save'&&info.value.configured)&&!confirm('切换或停用机器人会取消待发的 Telegram 通知，登录记录不受影响。确认继续？'))return
  busy.value=true;error.value=success.value=''
  try{
    const changes=editing.value ? {admin_id:form.admin_id,chat_id:form.chat_id,bot_token:token||undefined} : {}
    const result=await api<{username:string|null}>('bot',{action,code:code.value,...changes})
    if(action!=='test')edit(false)
    success.value=action==='pause'?'已停用 Telegram。':action==='test'?'测试消息已发送，配置未改变。':'已验证并启用 '+(result.username?'@'+result.username:'Telegram')+'。'
    await load();emit('updated')
  }catch(e){error.value=errorText(e)}finally{busy.value=false;code.value=''}
}
</script>
<template>
  <div class="grid min-w-0 gap-4">
    <p v-if="error" role="alert" class="error-panel">{{error}}</p>
    <p v-if="success" role="status" class="text-primary">{{success}}</p>
    <template v-if="info">
      <div class="grid min-w-0 items-start gap-4 xl:grid-cols-2">
        <Card class="surface min-w-0 gap-0 py-0">
          <div class="section-title"><h2 class="flex items-center gap-2"><Bot class="size-5 text-primary"/>Telegram Bot</h2><span class="rounded-full bg-muted px-3 py-1 text-xs" :class="info.issue!==null?'text-destructive':'text-primary'">{{info.state}}</span></div>
          <form class="grid gap-4 border-t p-5" @submit.prevent="submit(editing?'save':'test')">
            <template v-if="editing">
              <p class="text-xs leading-5 text-muted-foreground">{{info.configured?'修改管理员或通知群时无需重新填写 Token。':'请先给机器人发 /start。'}}保存时会自动测试投递，失败则保留原配置。</p>
              <div v-if="info.configured" class="flex flex-wrap items-center justify-between gap-2">
                <span class="text-sm">Bot Token · 已保存</span>
                <Button type="button" size="sm" variant="outline" :disabled="busy" @click="form.bot_token='';replacingToken=!replacingToken">{{replacingToken?'取消更换':'更换 Token'}}</Button>
              </div>
              <label v-if="!info.configured || replacingToken">{{info.configured?'新 Bot Token':'Bot Token'}}<Input v-model.trim="form.bot_token" :required="!info.configured" type="password" autocomplete="new-password" :placeholder="info.configured?'留空沿用已保存的 Token':'粘贴 BotFather 提供的 Token'"/></label>
              <div class="grid gap-3 sm:grid-cols-2"><label>管理员 ID<Input v-model.trim="form.admin_id" required inputmode="numeric" pattern="[1-9][0-9]*"/></label><label>通知 Chat ID<Input v-model.trim="form.chat_id" placeholder="默认使用管理员 ID"/></label></div>
            </template>
            <dl v-else class="detail-list">
              <dt>机器人</dt><dd>{{ info.username?'@'+info.username:'已绑定' }}</dd>
              <dt>Bot Token</dt><dd>••••••••••••</dd>
              <dt>管理员 ID</dt><dd>{{info.admin_id}}</dd><dt>Chat ID</dt><dd>{{info.chat_id}}</dd>
              <dt>最近检测</dt><dd>{{info.checked?clock(info.checked):'—'}}</dd><dt>最近成功投递</dt><dd>{{info.last?clock(info.last):'暂无'}}</dd>
            </dl>
            <label>动态验证码<Input v-model.trim="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" placeholder="请输入新的 6 位动态码" required/></label>
            <div class="flex flex-wrap gap-2">
              <Button v-if="editing" :disabled="busy"><Send/>保存并启用</Button>
              <Button type="button" :variant="editing?'outline':'default'" :disabled="busy||code.length!==6" @click="submit('test')">测试通知</Button>
              <Button v-if="info.configured" type="button" variant="outline" :disabled="busy" @click="edit(!editing)">{{editing?'取消':'修改配置'}}</Button>
              <Button v-if="!editing" type="button" variant="ghost" :disabled="busy||code.length!==6" @click="submit(info.paused?'resume':'pause')">{{info.paused?'恢复启用':'停用机器人'}}</Button>
            </div>
            <p v-if="busy" role="status" class="text-sm text-primary">正在处理，请勿重复提交…</p>
          </form>
        </Card>
        <Card class="surface min-w-0 gap-0 py-0">
          <div class="section-title"><h2 class="flex items-center gap-2"><Radio class="size-5 text-primary"/>扩展通知渠道</h2></div>
          <div class="grid gap-4 border-t p-5">
            <div v-for="name in ['Webhook','Bark','Email']" :key="name" class="flex flex-wrap items-center justify-between gap-2">
              <strong class="font-medium">{{name==='Email'?'邮件 · Resend':name}}</strong>
              <div class="flex items-center gap-2"><span class="text-xs text-muted-foreground">{{info.channels.includes(name)?'已配置目标':'未配置目标'}}</span>
                <Button size="xs" variant="outline" :aria-label="'测试 '+name" :disabled="busy||!info.channels.includes(name)" @click="open(name)">测试</Button>
              </div>
            </div>
            <p class="text-xs leading-5 text-muted-foreground">目标在主控的 /etc/ssh-tg/channels.json 配置。扩展渠道独立投递，待发送 {{info.extra_pending}} 条。全局规则和单机规则同时开启时才会发送。</p>
            <Button variant="outline" @click="emit('rules')"><SlidersHorizontal/>通知规则与渠道开关</Button>
          </div>
        </Card>
      </div>
      <MessageRoutes v-if="info.configured && info.routing" :key="info.routing.generation" :state="info.routing"
        :disabled="busy || editing || info.paused" @busy="busy=$event" @saved="success='消息路由已更新。';load()"/>
      <Card class="surface min-w-0 gap-0 py-0" :aria-busy="loading">
        <div class="section-title"><h2>实时队列</h2>
          <Button size="xs" variant="outline" :disabled="loading||busy" @click="load">{{loading?'刷新中…':'刷新队列'}}</Button>
        </div>
        <div class="grid gap-2 px-5 pb-3 text-xs sm:grid-cols-2 xl:grid-cols-4">
          <div v-for="q in info.queues" :key="q.channel" class="grid content-start gap-2 rounded-lg border p-3 tabular-nums">
            <div class="flex items-center justify-between gap-2">
              <strong>{{q.channel}}</strong><span class="text-sm" :class="q.pending?'text-primary':'text-muted-foreground'">待发 {{q.pending}}</span>
            </div>
            <div class="flex justify-between"><span>合并中 {{q.merging}}</span><span :class="{'text-destructive':q.retries}">重试 {{q.retries}}</span></div>
            <span class="text-muted-foreground">最长等待 {{queueWait(q.oldest_wait)}}</span>
            <span v-if="q.next_retry">最早重试 {{clock(q.next_retry)}}</span>
            <span v-if="q.limited_until" class="text-destructive">限流至 {{clock(q.limited_until)}}</span>
          </div>
        </div>
        <p class="px-5 pb-4 text-xs leading-5 text-muted-foreground">按原队列任务统计，待发含合并及重试。随面板自动刷新，时间为北京时间。</p>
      </Card>
      <Card class="surface min-w-0 gap-0 overflow-hidden py-0">
        <div class="section-title"><h2>投递记录</h2><span class="text-xs text-muted-foreground">北京时间</span></div>
        <div v-if="info.stats.length" class="grid gap-2 px-5 pb-4">
          <span class="text-xs text-muted-foreground">过去 24 小时 · 成功次数 / 投递尝试次数，含重试，不含测试</span>
          <div class="grid grid-cols-2 gap-2 lg:grid-cols-4">
            <button v-for="s in info.stats" :key="s.channel" class="grid gap-1 rounded-lg border p-3 text-left text-xs hover:bg-muted" :aria-pressed="filters.channel===s.channel" @click="filters.channel=filters.channel===s.channel?'':s.channel">
              <span>{{s.channel}}</span><strong class="text-lg tabular-nums">{{rate(s)}}</strong><span class="text-muted-foreground">{{s.success}} / {{s.total}} 次</span>
            </button>
          </div>
        </div>
        <div class="grid grid-cols-2 gap-2 px-5 pb-4 sm:grid-cols-4">
          <select v-model="filters.channel" aria-label="渠道筛选"><option value="">全部渠道</option><option v-for="n in ['Telegram','Webhook','Bark','Email']" :key="n">{{n}}</option></select>
          <select v-model="filters.kind" aria-label="类型筛选"><option value="">全部类型</option><option v-for="n in ['登录','上下线','离线','恢复','证书','域名','日报','测试']" :key="n">{{n}}</option></select>
          <select v-model="filters.failed" aria-label="投递结果"><option value="">全部结果</option><option value="false">已投递</option><option value="true">失败</option></select>
          <Input :model-value="filters.node" placeholder="分机 ID" aria-label="分机 ID" inputmode="numeric" @update:model-value="v=>filters.node=String(v).replace(/\D/g,'').replace(/^0+/,'').slice(0,15)"/>
        </div>
        <div class="overflow-x-auto"><table class="w-full whitespace-nowrap text-left text-sm" :aria-busy="loading"><thead><tr><th>时间</th><th>渠道 / 类型</th><th>尝试</th><th>结果</th><th>当次重试计划</th><th>操作</th></tr></thead>
          <tbody><tr v-for="item in info.events" :key="item.id">
            <td>{{clock(item.at)}}<small class="cell-sub">{{item.batch?'批次 ':''}}#{{item.id}}</small></td>
            <td>{{item.channel}}<small class="cell-sub">{{item.kind}} {{item.batch?'· '+item.count+' 条':''}} {{item.node?'· 分机 #'+item.node:''}}</small>
              <details v-if="item.nodes.length>1" class="mt-1 max-w-56 whitespace-normal text-xs">
                <summary class="cursor-pointer text-primary">{{item.nodes.length}} 台分机</summary>
                <span class="break-words text-muted-foreground">#{{item.nodes.join('、#')}}</span>
              </details>
            </td>
            <td>{{item.attempt?'第 '+item.attempt+' 次':item.batch?'次数不一':'—'}}</td>
            <td :class="item.code>=200&&item.code<300?'text-primary':'text-destructive'">{{resultLabel(item.code)}}</td>
            <td>{{item.due?clock(item.due):'—'}}</td>
            <td><Button v-if="item.retryable" size="xs" variant="outline" :disabled="busy||loading" @click="open(item.channel,item.id)">提前重试</Button><span v-else>—</span></td>
          </tr></tbody></table></div>
        <div v-if="!info.events.length" class="empty-state">暂无匹配的投递记录</div>
        <div class="page-controls"><span>第 {{page}} 页</span><div class="flex gap-2">
          <Button size="sm" variant="outline" :disabled="loading||page<=1" @click="move(page-1)">上一页</Button>
          <Button size="sm" variant="outline" :disabled="loading||!info.more" @click="move(page+1)">下一页</Button>
        </div></div>
      </Card>
      <Dialog :open="!!selected" @update:open="!$event&&!busy&&(selected=undefined)">
        <DialogContent v-if="selected" class="sm:max-w-md" :show-close-button="!busy">
          <DialogHeader><DialogTitle>{{selected.id?'提前重试 #'+selected.id:'测试 '+selected.channel}}</DialogTitle>
            <DialogDescription>{{selected.id?'仅提前原任务。合并批次将一并提前，若有任务已更新或取消则不执行。':'向主控已配置的 '+selected.channel+' 目标发送一条真实测试消息，不会开启或关闭该渠道。'}}</DialogDescription>
          </DialogHeader>
          <form class="grid gap-3" @submit.prevent="perform">
            <Input v-model.trim="confirmCode" aria-label="确认动态码" placeholder="新的 6 位动态码" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required :disabled="busy"/>
            <p v-if="operationError" role="alert" class="text-sm text-destructive">{{operationError}}</p>
            <Button :disabled="busy||confirmCode.length!==6">{{busy?'处理中…':selected.id?'确认提前重试':'发送测试消息'}}</Button>
          </form>
        </DialogContent>
      </Dialog>
    </template>
  </div>
</template>
<style scoped>label{display:grid;gap:8px;font-weight:500}select{min-width:0;border:1px solid var(--input);border-radius:6px;background:var(--background);padding:6px 9px}th,td{padding:12px 16px;border-top:1px solid var(--line)}th{color:var(--muted-foreground);font-size:12px;font-weight:500}</style>
