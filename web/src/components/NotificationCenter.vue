<script setup lang="ts">
import { ref, reactive, watch } from 'vue'
import { Bot, Radio, Send, SlidersHorizontal } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { api, clock, errorText } from '@/lib/api'
interface Info {
  state:string; username:string|null; configured:boolean; paused:boolean; admin_id:number; chat_id:string
  checked:number|null; last:number|null; issue:number|null; channels:string[]; extra_pending:number
  events:{at:number;channel:string;kind:string;node:number|null;code:number;due:number|null}[]
}
const props=defineProps<{revision:number}>()
const emit=defineEmits<{updated:[];rules:[]}>()
const info=ref<Info>()
const editing=ref(false)
const busy=ref(false)
const error=ref('')
const success=ref('')
const code=ref('')
const form=reactive({bot_token:'',admin_id:'',chat_id:''})
let revision=0
async function load(){
  const id=++revision
  try {
    const data=await api<Info>('bot')
    if(id!==revision)return
    if(!info.value)editing.value=!data.configured
    info.value=data
  }catch(e){error.value=errorText(e)}
}
watch(()=>props.revision,load,{immediate:true})
function edit(value:boolean){
  form.bot_token='';form.admin_id=String(info.value?.admin_id||'');form.chat_id=info.value?.chat_id||''
  code.value='';editing.value=value;error.value=success.value=''
}
async function submit(action:'save'|'test'|'pause'|'resume'){
  if(!info.value||busy.value)return
  if(editing.value&&(!form.bot_token||!form.admin_id)){error.value='请输入 Token 和管理员 ID。';return}
  if((action==='pause'||action==='save'&&info.value.configured)&&!confirm('切换或停用机器人会取消待发的 Telegram 通知，登录记录不受影响。确认继续？'))return
  busy.value=true;error.value=success.value=''
  try{
    const result=await api<{username:string|null}>('bot',{action,code:code.value,...(editing.value?form:{})})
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
              <p class="text-xs leading-5 text-muted-foreground">请先给机器人发 /start。保存时会自动测试投递，失败则保留原配置。密钥保存后无法查看。</p>
              <label>Bot Token<Input v-model.trim="form.bot_token" required type="password" autocomplete="off" placeholder="粘贴 BotFather 提供的 Token"/></label>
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
            <div v-for="name in ['Webhook','Bark','Email']" :key="name" class="flex items-center justify-between"><strong class="font-medium">{{name==='Email'?'邮件 · Resend':name}}</strong><span class="text-xs text-muted-foreground">{{info.channels.includes(name)?'已配置目标':'未配置目标'}}</span></div>
            <p class="text-xs leading-5 text-muted-foreground">目标在主控的 /etc/ssh-tg/channels.json 配置。扩展渠道独立投递，待发送 {{info.extra_pending}} 条。全局规则和单机规则同时开启时才会发送。</p>
            <Button variant="outline" @click="emit('rules')"><SlidersHorizontal/>通知规则与渠道开关</Button>
          </div>
        </Card>
      </div>
      <Card class="surface min-w-0 gap-0 overflow-hidden py-0">
        <div class="section-title"><h2>投递记录</h2><span class="text-xs text-muted-foreground">最近 100 次 · 北京时间</span></div>
        <div class="overflow-x-auto"><table class="w-full whitespace-nowrap text-left text-sm"><thead><tr><th>时间</th><th>渠道</th><th>类型</th><th>结果</th><th>当次重试计划</th></tr></thead>
          <tbody><tr v-for="(item,i) in info.events" :key="i"><td>{{clock(item.at)}}</td><td>{{item.channel}}</td><td>{{item.kind}} {{item.node?'#'+item.node:''}}</td><td :class="item.code>=200&&item.code<300?'text-primary':'text-destructive'">{{item.code>=200&&item.code<300?'已投递':item.code?'状态码 '+item.code:'网络异常'}}</td><td>{{item.due?clock(item.due):'—'}}</td></tr></tbody></table></div>
        <div v-if="!info.events.length" class="empty-state">暂无投递记录</div>
      </Card>
    </template>
  </div>
</template>
<style scoped>label{display:grid;gap:8px;font-weight:500}th,td{padding:12px 20px;border-top:1px solid var(--line)}th{color:var(--muted-foreground);font-size:12px;font-weight:500}</style>
