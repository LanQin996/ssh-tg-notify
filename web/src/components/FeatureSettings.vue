<script setup lang="ts">
import { computed, onActivated, onBeforeUnmount, ref } from 'vue'
import { BellRing, Check, CircleAlert, MessagesSquare, ShieldCheck } from '@lucide/vue'
import { SwitchRoot, SwitchThumb } from 'reka-ui'
import { Card } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { api, errorText, type Server, type Settings } from '@/lib/api'
import LoginOverrides from './LoginOverrides.vue'
import { cloneSettings, policyError } from '@/lib/loginPolicy'

defineProps<{ nodes: Server[] }>()

const chatOptions = [
  { key: 'chat_enabled', title: '访客私聊', hint: '关闭后暂停接收访客消息。管理员仍可回复未受限的历史对话，SSH 登录通知不受影响。' },
  { key: 'allow_media', title: '允许媒体消息', hint: '允许访客发送图片、语音、视频和文件。' },
  { key: 'protect_content', title: '内容保护', hint: '限制在 Telegram 中转发和保存私聊内容。' },
] as const
const notifications = [
  {key:'login_alerts',title:'SSH 登录通知',hint:'关闭后仍保存登录记录。'},
  {key:'offline_alerts',title:'分机离线',hint:'超过 3 分钟没有收到心跳时通知。'},
  {key:'recovery_alerts',title:'恢复在线',hint:'离线分机再次上报心跳时通知。'},
] as const
const available = ref<string[]>([])
const botUsername=ref('')
const manageUrl=location.origin+'/?manage'
const fields=[{key:'nickname',title:'昵称'},{key:'username',title:'@用户名'},{key:'tgid',title:'数字 ID'},{key:'reply_hint',title:'回复提示'}] as const
const alerts = [
  {key:'new_ip', title:'首次出现的 IP',hint:'在此分机保留的登录记录中未见过该 IP。'},
  {key:'new_user', title:'首次出现的用户',hint:'在此分机保留的登录记录中未见过该用户。'},
  {key:'root_password', title:'root 密码登录',hint:'使用 password 方式登录 root，不包括密钥登录。'},
  {key:'multiple_ips', title:'短时多来源',hint:'同一分机、同一用户在 10 分钟内出现至少 3 个非可信 IP。'},
  {key:'cross_nodes', title:'同一 IP 跨分机登录',hint:'按当前分机的可信列表判断。非可信 IP 在登录前 10 分钟内（含同一秒）已登录过其他分机，不限用户。'},
] as const
const ranges = [
  {start:'unusual_start',end:'unusual_end',title:'非常用时段',hint:'按登录发生时间标为异常。'},
  {start:'quiet_start',end:'quiet_end',title:'免打扰时段',hint:'此时收到的普通登录仅记录，不补发。'},
] as const
const periods = [ { value: 1, label: '1 小时' }, { value: 24, label: '24 小时' }, { value: 168, label: '7 天' } ] as const
const draft = ref<Settings>()
const saved = ref<Settings>()
const saving = ref(false)
const loading = ref(false)
const error = ref('')
const success = ref(false)
const dirty = computed(() => JSON.stringify(draft.value) !== JSON.stringify(saved.value))
const length = computed(() => Array.from(draft.value?.welcome ?? '').length)
const validation = computed(() => {
  const s = draft.value
  if (!s) return ''
  const d=s.display
  const rules=s.login_rules
  if (!Number.isInteger(rules.merge_minutes)||rules.merge_minutes<0||rules.merge_minutes>60) return '合并窗口应为 0 至 60 分钟的整数。'
  const problem = policyError(s)
  if (problem) return problem
  if(!d.nickname&&!d.username&&!d.tgid)return '请至少显示一项访客身份信息。'
  if(d.mini_app && !/^[a-zA-Z0-9_]{3,30}$/.test(d.short_name))return '请输入 BotFather 中注册的短名称（3–30 个字母、数字或下划线），不要填写网址。'
  if(!Number.isInteger(d.minutes)||d.minutes<1||d.minutes>60)return '连续消息间隔应为 1 至 60 分钟。'
  if (length.value > 500) return '欢迎语最多 500 个字符。'
  if (!Number.isInteger(s.max_per_minute) || s.max_per_minute < 1 || s.max_per_minute > 60) return '每分钟消息上限应为 1 至 60 的整数。'
  if (!Number.isInteger(s.dedup_seconds) || s.dedup_seconds < 0 || s.dedup_seconds > 300) return '重复消息过滤时间应为 0 至 300 的整数。'
  return ''
})
const canSave = computed(() => dirty.value && !validation.value && !saving.value && !loading.value)
defineExpose({ canSave, saving })

function restore() {
  if (saved.value) draft.value = cloneSettings(saved.value)
  success.value = false
  error.value = ''
}
async function load() {
  if (dirty.value || saving.value || loading.value) return
  loading.value = true
  try {
    const [data, info] = await Promise.all([api<Settings>('settings'),api<{channels:string[];username:string|null}>('bot')])
    botUsername.value=info.username||''
    available.value = info.channels
    if (!data.status_alerts) data.offline_alerts = data.recovery_alerts = false
    // Reopening the page can start a fetch while the previous values are editable.
    if (dirty.value) return
    saved.value = data
    restore()
  } catch (e) { error.value = errorText(e) }
  finally { loading.value = false }
}
async function save() {
  if (!draft.value || !canSave.value) return
  draft.value.login_rules.trusted=draft.value.login_rules.trusted.trim()
  const submission = cloneSettings(draft.value)
  if (!submission.display.mini_app && !/^[a-zA-Z0-9_]{3,30}$/.test(submission.display.short_name)) submission.display.short_name=draft.value.display.short_name=''
  submission.status_alerts = draft.value.status_alerts = submission.offline_alerts || submission.recovery_alerts
  saving.value = true
  success.value = false
  error.value = ''
  try {
    const data = await api<Settings>('settings', submission)
    saved.value = data
    if (JSON.stringify(draft.value) === JSON.stringify(submission)) {
      draft.value = cloneSettings(data)
      success.value = true
    }
  } catch (e) { error.value = errorText(e) }
  finally { saving.value = false }
}
function warnOnExit(event: BeforeUnloadEvent) {
  if (dirty.value) { event.preventDefault(); event.returnValue = true }
}
// KeepAlive preserves drafts between pages; automatic overview refreshes never reset this form.
onActivated(load)
window.addEventListener('beforeunload', warnOnExit)
onBeforeUnmount(() => window.removeEventListener('beforeunload', warnOnExit))
</script>

<template>
  <form id="feature-settings" class="settings" @submit.prevent="save">
    <div v-if="error || validation" class="error-panel" role="alert">
      <CircleAlert class="size-4 shrink-0"/>{{ validation || error }}
      <Button v-if="!dirty && error" type="button" variant="outline" size="sm" :disabled="loading" @click="load">重试</Button>
    </div>
    <div v-if="dirty" class="flex items-center gap-2 text-sm text-muted-foreground" role="status">
      <i class="size-1.5 rounded-full bg-[var(--warn)]"/>有未保存的修改
      <Button type="button" variant="link" size="xs" :disabled="saving" @click="restore">撤销修改</Button>
    </div>
    <p v-else-if="success" class="flex items-center gap-2 text-sm text-primary" role="status"><Check class="size-4"/>设置已保存</p>
    <Skeleton v-if="!draft && loading" class="h-64"/>
    <div v-if="draft" class="settings-grid">
      <div class="grid min-w-0 content-start gap-4">
      <Card class="surface settings-card">
        <div class="section-title"><h2><MessagesSquare/>私聊接待</h2></div>
        <div v-for="option in chatOptions" :key="option.key" class="setting-row">
          <div><Label :for="option.key">{{ option.title }}</Label><p>{{ option.hint }}</p></div>
          <SwitchRoot :id="option.key" v-model="draft[option.key]" class="switch" :aria-label="option.title" :disabled="saving">
            <SwitchThumb class="thumb"/>
          </SwitchRoot>
        </div>
        <div class="welcome-field">
          <div class="mb-2.5 flex items-center justify-between gap-2">
            <Label for="welcome">欢迎语</Label>
            <span class="text-xs tabular-nums" :class="length > 500 ? 'text-destructive' : 'text-muted-foreground'">{{ length }} / 500</span>
          </div>
          <textarea id="welcome" v-model="draft.welcome" rows="4" placeholder="可留空" :disabled="saving" :aria-invalid="length > 500"
            class="w-full resize-y rounded-lg border border-input bg-transparent px-3 py-2 text-sm leading-relaxed shadow-xs outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/40" />
        </div>
      </Card>
      <Card class="surface settings-card">
        <div class="section-title"><h2><MessagesSquare/>访客消息显示</h2></div>
        <div class="setting-row">
          <div><Label for="use-mini">点击 TGID 打开 Mini App</Label><p>关闭时只在每位访客最新一条消息下显示「管理访客」。</p></div>
          <SwitchRoot id="use-mini" v-model="draft.display.mini_app" class="switch" aria-label="使用 Mini App 管理访客" :disabled="saving"><SwitchThumb class="thumb"/></SwitchRoot>
        </div>
        <div v-if="draft.display.mini_app" class="welcome-field grid gap-3">
          <div class="grid gap-2 rounded-lg bg-muted p-3 text-xs leading-5">
            <span>在 @BotFather 发送 /newapp，选择 {{botUsername?'@'+botUsername:'当前机器人'}}，把下方地址填入 Web App URL：</span>
            <code class="select-all break-all text-primary">{{manageUrl}}</code>
            <span>将注册的 Short Name 填在下方。机器人用户名未就绪时使用折叠按钮；若链接打不开，回复访客消息发送 /manage。</span>
          </div>
          <Label for="app-short">Mini App 短名称</Label>
          <Input id="app-short" v-model.trim="draft.display.short_name" maxlength="30" placeholder="例如 visitors" :disabled="saving"/>
        </div>
        <div class="setting-row"><div><Label for="smart-display">智能精简</Label><p>同一访客连续发言时显示简短身份，切换访客后恢复完整信息。</p></div>
          <SwitchRoot id="smart-display" v-model="draft.display.smart" class="switch" aria-label="智能精简" :disabled="saving"><SwitchThumb class="thumb"/></SwitchRoot>
        </div>
        <div v-if="draft.display.smart" class="setting-row"><Label for="interval">连续消息间隔</Label><div class="numeric"><Input id="interval" v-model.number="draft.display.minutes" type="number" min="1" max="60" required :disabled="saving"/><span class="whitespace-nowrap">分钟</span></div></div>
        <div class="welcome-field grid gap-3">
          <div class="flex flex-wrap gap-4"><label v-for="item in fields" :key="item.key" class="flex items-center gap-2 text-sm"><input v-model="draft.display[item.key]" type="checkbox" :disabled="saving"/>{{item.title}}</label></div>
          <div class="rounded-lg bg-muted p-3 text-xs leading-6">
            <div class="mb-1 text-muted-foreground">消息预览 · 仅影响新消息</div>
            <div class="rounded-lg border bg-card px-3 py-2">
              <div class="flex flex-wrap gap-x-2 text-primary"><span v-if="draft.display.nickname">小蓝</span><span v-if="draft.display.username">@blue_example</span><span v-if="draft.display.tgid" :class="draft.display.mini_app?'underline':'text-foreground'">123456789</span><span v-else-if="draft.display.mini_app" class="underline">管理</span></div>
              <div v-if="draft.display.reply_hint" class="text-muted-foreground">长按或右键此消息，选择「回复」即可转达。</div>
              <div>你好，请问现在方便吗？</div>
            </div>
            <div v-if="draft.display.smart" class="mt-1 rounded-lg border bg-card px-3 py-2"><span class="text-primary">{{draft.display.nickname?'小蓝':draft.display.username?'@blue_example':'123456789'}}{{draft.display.mini_app && (draft.display.nickname||draft.display.username)?' · 管理':''}}</span><br/>我想咨询一个问题。</div>
            <div v-if="!draft.display.mini_app" class="mt-1 rounded-md bg-[var(--active)] p-1 text-center text-primary">管理访客</div>
          </div>
        </div>
      </Card>
      </div>
      <div class="grid min-w-0 content-start gap-4">
        <Card class="surface settings-card">
          <div class="section-title"><h2><ShieldCheck/>验证与消息过滤</h2></div>
          <div class="setting-row">
            <div><Label for="verify_hours">验证有效期</Label><p>仅对新通过的访客验证生效。</p></div>
            <Select v-model="draft.verify_hours" :disabled="saving">
              <SelectTrigger id="verify_hours" class="w-26 shrink-0" aria-label="验证有效期"><SelectValue/></SelectTrigger>
              <SelectContent><SelectItem v-for="item in periods" :key="item.value" :value="item.value">{{ item.label }}</SelectItem></SelectContent>
            </Select>
          </div>
          <div class="setting-row">
            <div><Label for="max_per_minute">每分钟消息上限</Label><p>每位访客每分钟 1 至 60 条。</p></div>
            <div class="numeric"><Input id="max_per_minute" v-model.number="draft.max_per_minute" type="number" inputmode="numeric" required min="1" max="60" :disabled="saving"/><span>条</span></div>
          </div>
          <div class="setting-row">
            <div><Label for="dedup_seconds">重复消息过滤</Label><p>0 至 300 秒内过滤相同消息，填 0 关闭。</p></div>
            <div class="numeric"><Input id="dedup_seconds" v-model.number="draft.dedup_seconds" type="number" inputmode="numeric" required min="0" max="300" :disabled="saving"/><span>秒</span></div>
          </div>
        </Card>
        <Card class="surface settings-card">
          <div class="section-title"><h2><BellRing/>分机通知</h2></div>
          <div v-for="option in notifications" :key="option.key" class="setting-row">
            <div><Label :for="option.key">{{option.title}}</Label><p>{{option.hint}}</p></div>
            <SwitchRoot :id="option.key" v-model="draft[option.key]" class="switch" :aria-label="option.title" :disabled="saving"><SwitchThumb class="thumb"/></SwitchRoot>
          </div>
          <div class="setting-row"><div><Label>扩展渠道</Label><p>按分机规则同步投递，关闭规则将取消对应的待发消息。{{available.length?'':'请先在主控配置 channels.json。'}}</p>
            <div class="mt-3 flex flex-wrap gap-4"><label v-for="channel in ['Webhook','Bark','Email']" :key="channel" class="flex items-center gap-2 text-sm" :class="{'opacity-50':!available.includes(channel)}"><input v-model="draft.channels" type="checkbox" :value="channel" :disabled="saving||!available.includes(channel)"/>{{channel}}</label></div>
          </div></div>
        </Card>
        <Card class="surface settings-card">
          <div class="section-title"><h2><ShieldCheck/>SSH 异常登录与免打扰</h2></div>
          <p class="px-5 pb-4 text-xs leading-5 text-muted-foreground">规则仅标记新记录，不会阻止 SSH 登录。命中异常时跳过免打扰和合并，仍遵循全局和分机通知开关。</p>
          <div v-for="opt in alerts" :key="opt.key" class="setting-row">
            <div><Label :for="opt.key">{{opt.title}}</Label><p>{{opt.hint}}</p></div>
            <SwitchRoot :id="opt.key" v-model="draft.login_rules[opt.key]" class="switch" :aria-label="opt.title" :disabled="saving"><SwitchThumb class="thumb"/></SwitchRoot>
          </div>
          <div class="welcome-field grid gap-2">
            <Label for="trusted-networks">可信来源 IP / CIDR</Label>
            <textarea id="trusted-networks" v-model="draft.login_rules.trusted" rows="3" :disabled="saving" class="w-full rounded-md border bg-transparent p-3 font-mono text-sm" placeholder="192.0.2.10&#10;2001:db8::/48"/>
            <p class="text-xs leading-5 text-muted-foreground">每行一个地址或规范网段，最多 32 行。仅豁免首次 IP、短时多来源和跨分机登录。</p>
          </div>
          <div v-for="period in ranges" :key="period.start" class="setting-row flex-wrap">
            <div><strong class="text-sm font-medium">{{period.title}}</strong><p>{{period.hint}}</p></div>
            <div class="flex items-center gap-2">
              <template v-for="(field,i) in [period.start,period.end]" :key="field">
                <span v-if="i" class="text-xs text-muted-foreground">至</span>
                <select v-model.number="draft.login_rules[field]" :aria-label="period.title+(i?'结束':'开始')" :disabled="saving" class="rounded-md border bg-background p-2 text-sm">
                  <option v-for="h in 24" :key="h" :value="h-1">{{String(h-1).padStart(2,'0')}}:00</option>
                </select>
              </template>
            </div>
          </div>
          <p class="px-5 pb-4 text-xs text-muted-foreground">使用北京时间，含开始、不含结束。可跨午夜，起止相同时关闭。</p>
          <p class="px-5 pb-4 text-xs leading-5 text-muted-foreground">风险取命中规则中的最高等级。高风险：root 密码登录、短时多来源、跨分机登录；中风险：首次 IP 或用户；低风险：非常用时段。</p>
          <div class="setting-row flex-wrap">
            <div class="flex-1"><Label for="merge-minutes">合并普通登录</Label><p>同一分机、用户、IP 和认证方式的登录在窗口结束后合发。0 关闭，最多 60 分钟。开启消息路由后，Telegram 改用路由策略。</p></div>
            <div class="numeric"><Input id="merge-minutes" v-model.number="draft.login_rules.merge_minutes" type="number" min="0" max="60" required :disabled="saving"/><span>分钟</span></div>
          </div>
          <LoginOverrides v-model="draft.login_overrides" :rules="draft.login_rules" :nodes="nodes" :alerts="alerts" :saving="saving"/>
        </Card>
      </div>
    </div>
  </form>
</template>

<style scoped>
.settings, .settings-grid { display:grid; gap:16px; min-width:0; grid-template-columns:minmax(0,1fr); }
.settings-grid { align-items:start; }
@media(min-width:1120px) { .settings-grid { grid-template-columns:repeat(2,minmax(0,1fr)); } }
.settings-card { padding:0; gap:0; min-width:0; }
.section-title h2 { display:flex; align-items:center; gap:9px; }
.section-title svg { width:18px; height:18px; color:var(--primary); }
.setting-row, .welcome-field { margin:0 20px; padding:17px 0; border-top:1px solid var(--line); }
.setting-row { display:flex; align-items:center; gap:16px; justify-content:space-between; }
.setting-row p { color:var(--muted-foreground); font-size:12px; margin-top:6px; line-height:1.55; }
.setting-row label { line-height:1.45; cursor:pointer; }
.numeric { display:flex; align-items:center; flex-shrink:0; width:104px; gap:8px; color:var(--muted-foreground); font-size:13px; }
.numeric input { color:var(--foreground); font-variant-numeric:tabular-nums; padding-inline:9px; }
.switch { flex-shrink:0; width:36px; height:21px; border-radius:20px; background:var(--input); padding:3px; }
.switch[data-state=checked] { background:var(--primary); }
.thumb { display:block; background:white; width:15px; height:15px; border-radius:100%; box-shadow:0 1px 3px #0002; transition:transform .15s; }
.switch[data-state=checked] .thumb { background:var(--primary-fg); transform:translateX(15px); }
@media(max-width:640px){ .setting-row,.welcome-field{margin-inline:15px;padding:14px 0;} .setting-row{gap:10px;} }
</style>
