<script lang="ts">
interface Rule { mode: 'instant' | 'batch' | 'daily' | 'record' | 'off'; topic: number; silent: boolean }
interface Policy {
  enabled: boolean; group: string; window: number; minute: number; offset: number
  report: boolean; report_topic: number; report_silent: boolean; rules: Record<string, Rule>
}
export interface RouteState { generation: number; group: string; config: Policy | null; recorded: Record<string, number> }
</script>
<script setup lang="ts">
import { computed, ref } from 'vue'
import { Route, LockKeyhole, Send, ChevronDown } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { api, errorText } from '@/lib/api'

const props = defineProps<{ state: RouteState; disabled: boolean }>()
const emit = defineEmits<{ saved: []; busy: [value: boolean] }>()
const groups = [
  { name: '重要告警', keys: ['risk','failure','offline'] },
  { name: 'SSH 登录', keys: ['login'] },
  { name: 'SSL 证书', keys: ['deployed','expiry','component'] },
  { name: '域名管理', keys: ['domain'] },
  { name: '恢复通知', keys: ['recovery'] },
]
const labels: Record<string,string> = {
  login:'普通 SSH 登录', risk:'异常 SSH 登录', offline:'服务器离线', recovery:'服务器恢复',
  deployed:'证书部署成功', failure:'证书失败 / 组件离线', expiry:'证书即将到期', component:'组件接入 / 恢复', domain:'域名注册到期',
}
function defaults(): Policy {
  const rules: Record<string,Rule> = {}
  for (const key in labels) {
    const batch = ['login','deployed','component'].includes(key)
    rules[key] = {mode: batch ? 'batch' : 'instant', topic: 0, silent: batch || key==='recovery'}
  }
  return { enabled:false, group:props.state.group, window:60, minute:1320, offset:480, report:true, report_topic:0, report_silent:true, rules }
}
const form = ref<Policy>(props.state.config ? JSON.parse(JSON.stringify(props.state.config)) : defaults())
const opened = ref(false)
const code = ref('')
const error = ref('')
const success = ref('')
const saving = ref(false)
const groupReady = computed(() => /^-[1-9][0-9]*$/.test(props.state.group))
const two = (v:number) => String(v).padStart(2,'0')
const hhmm = (v:number) => two(Math.floor(v/60))+':'+two(v%60)
const time = computed({ get: () => hhmm(form.value.minute), set: (s:string) => {
  const [h,m] = s.split(':').map(Number); form.value.minute = h*60+m
}})
const offsets = Array.from({length:105},(_,i)=>i*15-720)
const requiresReport = computed(()=>Object.values(form.value.rules).some(r=>r.mode==='daily'))
const canSend = (r:Rule) => ['instant','batch'].includes(r.mode)
const ready = computed(()=>!saving.value && !props.disabled && /^[0-9]{6}$/.test(code.value) && (!form.value.enabled || (groupReady.value && (form.value.report || !requiresReport.value))))
async function submit(test:boolean) {
  if (!ready.value) return
  if (!test && !confirm('更改路由将取消待投递的运维通知并重置统计，不删除登录记录。'+(form.value.enabled?'会先向每个目标各发一条静音测试消息。':'关闭后恢复原通知 Chat ID 直发。')+'确认继续？')) return
  saving.value=true; emit('busy',true); error.value=success.value=''
  try {
    const draft = JSON.parse(JSON.stringify(form.value)) as Policy
    for (const r of Object.values(draft.rules)) r.topic=Number(r.topic)
    draft.report_topic=Number(draft.report_topic)
    await api('bot',{action:test?'routes_test':'routes_save',code:code.value,routing:draft,generation:props.state.generation})
    if (test) success.value='话题验证通过，设置未改变。保存时请使用新的动态码。'
    else emit('saved')
  } catch(e) { error.value=errorText(e) }
  finally { saving.value=false; emit('busy',false); code.value='' }
}
</script>
<template>
  <Card class="surface min-w-0 gap-0 overflow-hidden py-0">
    <div class="section-title flex-wrap gap-2">
      <h2 class="flex items-center gap-2"><Route class="size-5 text-primary"/>消息路由</h2>
      <Button variant="outline" size="sm" :aria-expanded="opened" @click="opened=!opened">{{ opened?'收起':'配置路由' }}<ChevronDown :class="opened && 'rotate-180'"/></Button>
    </div>
    <div class="flex flex-wrap items-center gap-x-5 gap-y-2 px-5 pb-4 text-sm">
      <span class="inline-flex items-center gap-1.5"><LockKeyhole class="size-3.5 text-primary"/>访客消息 · 管理员私聊</span>
      <span class="text-muted-foreground">{{ state.config ? '运维通知 · 已分流至 '+state.group : '未启用 · 仍使用原通知 Chat ID' }}</span>
    </div>
    <form v-if="opened" class="grid min-w-0 gap-4 border-t p-5" @submit.prevent="submit(false)">
      <div v-if="!groupReady" class="rounded-lg bg-muted p-3 text-sm leading-6">请新建私有群组并邀请机器人，授予发消息权限。在上方「修改配置」把通知 Chat ID 设为群组的负数 ID，管理员 ID 保持不变。启用话题后即可按类别分流。</div>
      <fieldset :disabled="disabled || saving || !groupReady" class="grid min-w-0 gap-4">
        <label class="flex items-center gap-2 font-medium"><input v-model="form.enabled" type="checkbox"/>启用群组消息路由</label>
        <template v-if="form.enabled">
          <p class="text-xs leading-5 text-muted-foreground">目标群组：{{ state.group }}。在 Telegram 复制话题内的消息链接，例：t.me/c/群号/123/456 中的 123 是话题 ID。填 0 发到群组默认会话。请仅使用受信任的私有群组；话题不隔离群成员权限。</p>
          <section v-for="g in groups" :key="g.name" class="rounded-lg border">
            <h3 class="bg-muted/50 px-3 py-2 text-xs font-medium text-muted-foreground">{{g.name}}</h3>
            <div v-for="k in g.keys" :key="k" class="grid grid-cols-2 items-center gap-3 border-t p-3 sm:grid-cols-[1fr_8rem_8rem_4rem]">
              <div class="text-sm font-medium">{{labels[k]}}<small v-if="state.recorded[k]!=null" class="cell-sub">累计记录 {{state.recorded[k]}} 条</small></div>
              <select v-model="form.rules[k].mode" class="min-w-0 rounded-md border bg-background p-2 text-sm" :aria-label="labels[k]+'投递策略'">
                <option value="instant">实时推送</option><option value="batch">合并推送</option><option value="daily">仅日报</option><option value="record">仅后台记录</option><option value="off">关闭通知</option>
              </select>
              <template v-if="canSend(form.rules[k])">
                <label class="flex items-center gap-2 whitespace-nowrap text-xs text-muted-foreground">话题<input type="number" v-model.number="form.rules[k].topic" min="0" max="2147483647" :aria-label="labels[k]+'话题 ID'" class="h-9 w-full min-w-0 rounded-md border bg-transparent px-2 text-foreground"/></label>
                <label class="flex items-center gap-1.5 text-xs"><input type="checkbox" v-model="form.rules[k].silent" :aria-label="labels[k]+'静音'"/>静音</label>
              </template>
            </div>
          </section>
          <p class="text-xs leading-5 text-muted-foreground">仅后台记录：累计次数，不进日报。关闭通知：不计入路由统计，原始登录记录仍保留。域名提醒还需在 LanQin-DNS 的「关联应用」中允许上报。合并仅作用于同类事件，代替 Telegram 原有的同源合并。</p>
          <div class="flex flex-wrap items-center gap-4 text-sm">
            <label>合并窗口（秒）<Input v-model.number="form.window" type="number" min="10" max="3600" required class="mt-1 w-32"/></label>
            <label>固定时区<select v-model.number="form.offset" class="mt-1 block h-9 rounded-md border bg-background px-2"><option v-for="v in offsets" :key="v" :value="v">UTC{{v<0?'-':'+'}}{{hhmm(Math.abs(v))}}</option></select></label>
          </div>
          <div class="flex flex-wrap items-center gap-4 rounded-lg border p-3 text-sm">
            <label class="flex items-center gap-2"><input type="checkbox" v-model="form.report"/>每日运维报告</label>
            <template v-if="form.report">
              <input type="time" v-model="time" required aria-label="日报发送时间" class="h-9 rounded-md border bg-background px-2"/>
              <label class="flex items-center gap-2">话题<Input v-model.number="form.report_topic" type="number" min="0" max="2147483647" class="w-24"/></label>
              <label class="flex items-center gap-2"><input type="checkbox" v-model="form.report_silent"/>静音</label>
            </template>
          </div>
          <p v-if="!form.report && requiresReport" role="alert" class="error-panel">存在「仅日报」策略，请开启日报或更改策略。</p>
        </template>
        <div v-if="form.enabled || state.config" class="flex flex-wrap items-end gap-3">
          <label class="text-sm">动态验证码<Input v-model.trim="code" type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="6 位动态码" class="mt-1 w-36"/></label>
          <Button type="button" v-if="form.enabled" variant="outline" @click="submit(true)" :disabled="!ready"><Send/>测试话题</Button>
          <Button type="submit" :disabled="!ready">{{saving?'验证中…':form.enabled?'验证并保存路由':'关闭路由'}}</Button>
        </div>
      </fieldset>
      <p v-if="error" role="alert" class="error-panel">{{error}}</p>
      <p v-if="success" role="status" class="text-sm text-primary">{{success}}</p>
    </form>
  </Card>
</template>
