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
import { api, errorText, type Settings } from '@/lib/api'

const chatOptions = [
  { key: 'chat_enabled', title: '访客私聊', hint: '关闭后暂停接收访客消息。管理员仍可回复未受限的历史对话，SSH 登录通知不受影响。' },
  { key: 'allow_media', title: '允许媒体消息', hint: '允许访客发送图片、语音、视频和文件。' },
  { key: 'protect_content', title: '内容保护', hint: '限制在 Telegram 中转发和保存私聊内容。' },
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
  if (length.value > 500) return '欢迎语最多 500 个字符。'
  if (!Number.isInteger(s.max_per_minute) || s.max_per_minute < 1 || s.max_per_minute > 60) return '每分钟消息上限应为 1 至 60 的整数。'
  if (!Number.isInteger(s.dedup_seconds) || s.dedup_seconds < 0 || s.dedup_seconds > 300) return '重复消息过滤时间应为 0 至 300 的整数。'
  return ''
})
const canSave = computed(() => dirty.value && !validation.value && !saving.value && !loading.value)
defineExpose({ canSave, saving })

function restore() {
  if (saved.value) draft.value = { ...saved.value }
  success.value = false
  error.value = ''
}
async function load() {
  if (dirty.value || saving.value || loading.value) return
  loading.value = true
  try {
    const data = await api<Settings>('settings')
    // Reopening the page can start a fetch while the previous values are editable.
    if (dirty.value) return
    saved.value = data
    restore()
  } catch (e) { error.value = errorText(e) }
  finally { loading.value = false }
}
async function save() {
  if (!draft.value || !canSave.value) return
  const submission = { ...draft.value }
  saving.value = true
  success.value = false
  error.value = ''
  try {
    const data = await api<Settings>('settings', submission)
    saved.value = data
    if (JSON.stringify(draft.value) === JSON.stringify(submission)) {
      draft.value = { ...data }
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
          <div class="setting-row">
            <div><Label for="status_alerts">分机上下线提醒</Label><p>分机离线或恢复在线时，发送 Telegram 通知。</p></div>
            <SwitchRoot id="status_alerts" v-model="draft.status_alerts" class="switch" aria-label="分机上下线提醒" :disabled="saving"><SwitchThumb class="thumb"/></SwitchRoot>
          </div>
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
.switch[data-state=checked] .thumb { transform:translateX(15px); }
@media(max-width:640px){ .setting-row,.welcome-field{margin-inline:15px;padding:14px 0;} .setting-row{gap:10px;} }
</style>
