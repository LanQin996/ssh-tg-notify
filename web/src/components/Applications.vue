<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { Check, CircleAlert, Copy, Ellipsis, ExternalLink, GlobeLock, KeyRound, LoaderCircle, Settings2, ShieldCheck, Unplug, X } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { api, errorText, type Server } from '@/lib/api'
import { canAuthorize, manualPolicy, modeNames, normalizedPolicy, panelOrigin, retainedScope, scopeChanges, type AppStatus } from '@/lib/appScope'
import AppScopeForm from './AppScopeForm.vue'
import CertificateStatus from './CertificateStatus.vue'

const props = defineProps<{ nodes: Server[]; revision: number; now: number }>()
defineEmits<{ servers: [] }>()
const permissions = '应用可读取所选分机状态、写入证书摘要并发送预设告警，不能查看 SSH 日志或控制服务器。Telegram 证书提醒可包含一个证书域名。'
const actions = {
  create: { title: '确认关联 LanQin-DNS', submit: '确认关联', description: '验证后将生成一次性展示的应用凭据，请在 DNS 面板保存。' },
  scope: { title: '确认修改授权', submit: '保存授权', description: '仅移除不再授权的分机及其摘要和待发提醒，其他分机不受影响。更改面板地址将取消进行中的配对。' },
  rotate: { title: '轮换应用凭据', submit: '确认轮换', description: '旧凭据将立即失效，进行中的证书配对会中断。请将新凭据更新到 DNS 面板，授权范围不变。' },
  revoke: { title: '吊销应用授权', submit: '确认吊销', description: '应用将立即失去访问权限，凭据、分机授权、证书摘要和待发提醒将被删除。SSH 分机不受影响。' },
}
type Action = keyof typeof actions
const data = ref<AppStatus>()
const loading = ref(false), loadError = ref(''), notice = ref('')
const action = ref<Action>('create')
const step = ref<'edit' | 'verify' | 'token'>()
const url = ref(''), ids = ref<number[]>([]), baseline = ref('')
const code = ref(''), otp = ref<HTMLInputElement>(), focused = ref(false)
const busy = ref(false), error = ref(''), token = ref(''), copied = ref(false)
const currentIds = computed(() => data.value?.nodes.map(n => n.id) ?? [])
const policy = ref(manualPolicy())
const active = computed(() => data.value?.policy ?? manualPolicy())
const effective = computed(() => retainedScope(policy.value, currentIds.value, ids.value, props.nodes))
const version = computed(() => data.value?.revision ?? JSON.stringify([data.value?.origin, currentIds.value, active.value]))
const available = computed(() => new Set(props.nodes.filter(canAuthorize).map(n => n.id)))
const conflict = computed(() => baseline.value !== version.value || (
  step.value === 'verify' && (action.value === 'create' || action.value === 'scope') &&
  [...effective.value, ...policy.value.blocked].some(id => !available.value.has(id))
))
const changes = computed(() => scopeChanges(currentIds.value, effective.value))
const exclusions = computed(() => scopeChanges(active.value.blocked, policy.value.blocked))
const unchanged = computed(() => panelOrigin(url.value) === data.value?.origin && !changes.value.added.length && !changes.value.removed.length &&
  JSON.stringify(normalizedPolicy(active.value)) === JSON.stringify(normalizedPolicy(policy.value)))
const names = computed(() => new Map(props.nodes.map(n => [n.id, n.name])))
const review = computed(() => action.value === 'scope' ? [
  { label: '新增', ids: changes.value.added }, { label: '移除', ids: changes.value.removed },
  { label: '禁止', ids: exclusions.value.added }, { label: '解除禁止', ids: exclusions.value.removed },
] : action.value === 'create' ? [{ label: '授权', ids: effective.value }, { label: '禁止', ids: policy.value.blocked }] : [])

let seq = 0
async function load() {
  const request = ++seq
  loading.value = true
  try {
    const result = await api<AppStatus>('apps')
    if (request !== seq) return
    data.value = result
    loadError.value = ''
  } catch (e) {
    if (request === seq) loadError.value = errorText(e)
  } finally { if (request === seq) loading.value = false }
}
watch(() => props.revision, () => { if (!busy.value) void load() }, { immediate: true })

function begin(kind: Action) {
  notice.value = error.value = code.value = ''
  action.value = kind
  baseline.value = version.value
  if (kind !== 'create') {
    policy.value = normalizedPolicy(active.value)
    url.value = data.value?.origin ?? ''
    ids.value = [...currentIds.value]
  }
  step.value = kind === 'scope' ? 'edit' : 'verify'
}
function close() {
  if (busy.value) return
  step.value = undefined
  error.value = code.value = token.value = ''
  copied.value = false
  if (action.value !== 'create' || data.value?.origin || !data.value) {
    policy.value = manualPolicy()
    url.value = ''
    ids.value = []
  }
}
function back() {
  if (action.value !== 'scope' || conflict.value) return close()
  error.value = code.value = ''
  step.value = 'edit'
}
function inputCode(event: Event) {
  const input = event.target as HTMLInputElement
  code.value = input.value = input.value.replace(/[^0-9]/g, '').slice(0, 6)
}
async function submit() {
  if (busy.value || conflict.value || step.value !== 'verify' || code.value.length !== 6) return
  busy.value = true
  error.value = ''
  loading.value = false
  ++seq // Do not let a pre-change refresh replace the result of this request.
  try {
    const result = await api<{ token?: string }>('apps', {
      action: action.value, origin: panelOrigin(url.value), nodes: policy.value.mode === 'manual' ? ids.value : [],
      policy: normalizedPolicy(policy.value), expected: data.value?.revision, code: code.value,
    })
    data.value = undefined
    if (result.token) {
      token.value = result.token
      step.value = 'token'
    } else {
      notice.value = action.value === 'revoke' ? '已吊销 LanQin-DNS 授权。' : '授权已更新，保留分机的摘要与提醒不变。'
      policy.value = manualPolicy()
      step.value = undefined
      ids.value = []
      url.value = ''
    }
    void load()
  } catch (e) {
    error.value = errorText(e)
    void nextTick(() => otp.value?.focus())
  } finally { busy.value = false; code.value = '' }
}
async function copyToken() {
  try {
    await navigator.clipboard.writeText(token.value)
    copied.value = true
    error.value = ''
  } catch { error.value = '无法访问剪贴板，请选中上方凭据手动复制。' }
}
</script>

<template>
  <div class="grid min-w-0 gap-4 text-sm">
    <div v-if="loadError" role="alert" class="error-panel">
      <CircleAlert class="size-4 shrink-0" /><span class="flex-1">{{ loadError }}</span>
      <Button variant="outline" size="sm" :disabled="loading" @click="load">重试</Button>
    </div>
    <div v-if="notice" role="status" class="flex items-center gap-2 rounded-lg border bg-muted/40 px-4 py-2">
      <Check class="size-4" /><span class="flex-1">{{ notice }}</span>
      <Button variant="ghost" size="icon-xs" aria-label="关闭提示" @click="notice = ''"><X /></Button>
    </div>
    <div v-if="!data && loading" class="flex items-center justify-center gap-2 py-20 text-muted-foreground" role="status">
      <LoaderCircle class="size-4 animate-spin" />正在读取应用授权…
    </div>
    <template v-if="data">
      <Card class="surface min-w-0 gap-0 py-0">
        <header class="flex flex-wrap items-center justify-between gap-4 p-4 sm:p-6">
          <div class="flex min-w-0 items-center gap-3.5">
            <div class="app-icon"><GlobeLock class="size-7" /></div>
            <div class="min-w-0">
              <div class="flex flex-wrap items-center gap-2.5">
                <h2 class="text-lg font-semibold tracking-tight">LanQin-DNS</h2>
                <span class="connection" :class="{ linked: data.origin }">{{ data.origin ? '已授权' : '未关联' }}</span>
              </div>
              <p class="mt-1 break-all text-[13px] text-muted-foreground">{{ data.origin || '集中查看分机的 SSL 证书状态，接收到期和异常提醒。' }}</p>
            </div>
          </div>
          <div v-if="data.origin" class="flex flex-wrap gap-2">
            <Button variant="outline" @click="begin('scope')"><Settings2 />管理授权</Button>
            <Button as="a" :href="data.origin + '/#servers'" rel="noreferrer" target="_blank">打开 DNS 面板<ExternalLink /></Button>
            <DropdownMenu>
              <DropdownMenuTrigger as-child><Button variant="outline" size="icon" aria-label="更多应用操作"><Ellipsis /></Button></DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem @select="begin('rotate')"><KeyRound />轮换凭据</DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem variant="destructive" @select="begin('revoke')"><Unplug />吊销授权</DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>
        <div v-if="!data.origin" class="setup border-t">
          <div class="min-w-0 p-4 sm:p-6">
            <AppScopeForm v-model:url="url" v-model:ids="ids" v-model:policy="policy" :nodes="nodes" :editing="false" :unchanged="false" @next="begin('create')" @servers="$emit('servers')" />
          </div>
          <aside class="guide">
            <h3 class="font-semibold">接入步骤</h3>
            <ol>
              <li><strong>选择授权模式</strong><p>启用自动关联或指定分组后，新增分机无需再到这里逐台勾选。</p></li>
              <li><strong>验证并复制凭据</strong><p>使用身份验证器的 6 位动态码确认。应用凭据仅显示一次。</p></li>
              <li><strong>在 DNS 面板确认</strong><p>首次保存应用凭据。之后分机发起申请，只需在 DNS 面板核对编号和识别码。</p></li>
            </ol>
            <div class="mt-6 border-t pt-5"><h3 class="flex items-center gap-2 font-medium"><ShieldCheck class="size-4" />应用权限</h3>
              <p>{{ permissions }}</p>
            </div>
          </aside>
        </div>
        <div v-else class="flex flex-wrap items-center gap-x-5 gap-y-2 border-t px-4 py-3 text-[13px] text-muted-foreground sm:px-6">
          <span class="font-medium text-foreground">{{ modeNames[active.mode] }}</span>
          <span v-if="active.teams.length" class="break-all">{{ active.teams.join('、') }}</span>
          <span>已授权 {{ data.nodes.length }} 台</span><span>已禁止 {{ active.blocked.length }} 台</span>
          <a v-if="data.pending" class="font-medium text-[var(--warn)] underline underline-offset-4" :href="data.origin + '/#servers'" target="_blank" rel="noreferrer">{{ data.pending }} 台待配对，前往 DNS 确认</a>
        </div>
      </Card>
      <CertificateStatus v-if="data.origin" :automatic="active.mode !== 'manual'" :nodes="nodes" :summaries="data.nodes" :now="now" @manage="begin('scope')" />
    </template>
  </div>

  <Dialog :open="!!step" @update:open="open => { if (!open && step !== 'token') close() }">
    <DialogContent class="max-h-[92dvh] grid-cols-[minmax(0,1fr)] gap-5 overflow-y-auto p-5 sm:max-w-lg sm:p-6"
      :show-close-button="!busy && step !== 'token'" @interact-outside.prevent>
      <template v-if="step === 'token'">
        <DialogHeader class="text-left">
          <DialogTitle>请保存应用凭据</DialogTitle>
          <DialogDescription>凭据仅显示一次。请在 LanQin-DNS 的「关联应用」中保存，关闭后无法再次查看。</DialogDescription>
        </DialogHeader>
        <code class="rounded-lg border bg-muted/70 p-4 text-sm leading-6 break-all select-all">{{ token }}</code>
        <Button class="w-full" @click="copyToken"><Check v-if="copied" /><Copy v-else />{{ copied ? '已复制' : '复制凭据' }}</Button>
        <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
        <div class="flex flex-wrap items-center justify-between gap-2 border-t pt-4">
          <Button as="a" variant="link" class="px-0" :href="panelOrigin(url) + '/#apps'" target="_blank" rel="noreferrer">打开 DNS 面板<ExternalLink /></Button>
          <Button variant="outline" @click="close">我已保存</Button>
        </div>
      </template>
      <template v-else-if="step">
        <DialogHeader class="pr-5 text-left">
          <DialogTitle>{{ step === 'edit' ? '管理授权' : actions[action].title }}</DialogTitle>
          <DialogDescription>{{ step === 'edit' ? permissions : actions[action].description }}</DialogDescription>
        </DialogHeader>
        <div v-if="conflict" role="alert" class="grid gap-4 text-sm">
          授权信息或分机状态已变更，请关闭后重新操作。
          <Button @click="close">关闭</Button>
        </div>
        <AppScopeForm v-else-if="step === 'edit'" v-model:url="url" v-model:ids="ids" v-model:policy="policy" :nodes="nodes" :editing="true" :unchanged="unchanged"
          @cancel="close" @next="step = 'verify'; nextTick(() => otp?.focus())" />
        <form v-else class="grid min-w-0 gap-5 text-sm" @submit.prevent="submit">
          <div class="grid min-w-0 gap-2 rounded-lg border bg-muted/40 p-3 text-[13px]">
            <p v-if="action === 'scope' && panelOrigin(url) !== data?.origin" class="break-all text-muted-foreground">原地址：{{ data?.origin }}</p>
            <p class="break-all font-medium">{{ panelOrigin(url) }}</p>
            <p class="break-all">{{ modeNames[policy.mode] }}{{ policy.mode === 'teams' ? '：' + policy.teams.join('、') : '' }}</p>
            <p>{{ action === 'revoke' ? '将解除授权' : '已授权范围' }}：{{ effective.length }} 台分机 · 禁止 {{ policy.blocked.length }} 台</p>
            <p v-if="review.length && policy.mode !== 'manual'" class="text-[var(--warn)]">符合条件的现有和新增分机可主动申请，DNS 确认后自动授权。</p>
            <div v-if="review.some(item => item.ids.length)" class="max-h-32 overflow-y-auto">
              <p v-for="item in review.filter(item => item.ids.length)" :key="item.label" class="break-all text-muted-foreground">
                {{ item.label }} {{ item.ids.length }} 台：{{ item.ids.map(id => (names.get(id) || '分机') + ' #' + id).join('、') }}
              </p>
            </div>
            <p v-if="!ids.length && review.length && policy.mode === 'manual'" class="text-[var(--warn)]">未选择分机，关联后暂时无法同步证书。</p>
          </div>
          <div>
            <label for="app-code" class="mb-2 block font-medium">身份验证器动态码</label>
            <div class="otp-group">
              <input id="app-code" ref="otp" :value="code" required inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code"
                :disabled="busy" @focus="focused = true" @blur="focused = false" @input="inputCode" />
              <span v-for="n in 6" :key="n" :class="{ active: focused && Math.min(code.length + 1, 6) === n }" aria-hidden="true">{{ code[n-1] }}</span>
            </div>
            <p v-if="error" role="alert" class="mt-2 text-destructive">{{ error }}</p>
          </div>
          <div class="flex justify-end gap-2">
            <Button type="button" variant="outline" :disabled="busy" @click="back">{{ review.length ? '上一步' : '取消' }}</Button>
            <Button type="submit" :variant="action === 'revoke' ? 'destructive' : 'default'" :disabled="busy || code.length !== 6">
              <LoaderCircle v-if="busy" class="animate-spin" />{{ actions[action].submit }}
            </Button>
          </div>
        </form>
      </template>
    </DialogContent>
  </Dialog>
</template>

<style scoped>
.app-icon { display:grid; place-items:center; width:48px; height:48px; flex-shrink:0; background:var(--primary); color:var(--primary-fg); border-radius:13px; }
.connection { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:20px; background:var(--muted); color:var(--muted-foreground); font-size:12px; }
.connection::before { content:''; width:6px; height:6px; border-radius:50%; background:currentColor; }
.linked { color:light-dark(#047857,#6ee7b7); background:color-mix(in srgb, currentColor 10%, transparent); }
.setup { display:grid; grid-template-columns:minmax(0,1.6fr) minmax(280px,1fr); }
.guide { background:var(--subtle); border-left:1px solid var(--border); border-bottom-right-radius:14px; padding:24px; }
.guide ol { display:grid; gap:22px; margin-top:20px; counter-reset:step; }
.guide li { position:relative; padding-left:36px; }
.guide li::before { counter-increment:step; content:counter(step); display:grid; place-items:center; position:absolute; left:0; width:24px; height:24px; border-radius:50%; border:1px solid var(--border); font-size:12px; background:var(--card); }
.guide li:not(:last-child)::after { content:''; position:absolute; top:29px; bottom:-17px; width:1px; left:12px; background:var(--border); }
.guide strong { font-weight:500; }
.guide p { font-size:13px; line-height:1.65; color:var(--muted-foreground); margin-top:4px; }
@media(max-width:1023px) {
  .setup { grid-template-columns:minmax(0,1fr); }
  .guide { border-left:0; border-top:1px solid var(--border); padding:18px; border-radius:0 0 14px 14px; }
}
@media(max-width:420px) {
  header [data-slot=button] { font-size:12px; gap:5px; padding-inline:8px; }
  .app-icon { width:40px; height:40px; }
}
</style>
