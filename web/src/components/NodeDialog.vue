<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { Check, Clock3, Copy, KeyRound, LoaderCircle, ShieldAlert, Terminal } from '@lucide/vue'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Input } from '@/components/ui/input'
import NodeSources from './NodeSources.vue'
import { api, clock, errorText, type Pair, type Server } from '@/lib/api'

type Action = 'add' | 'rename' | 'pair' | 'revoke'
const emit = defineEmits<{ updated: [] }>()
const open = ref(false)
const action = ref<Action>('add')
const selected = ref<Server>()
const name = ref('')
const hardening = ref(true)
const busy = ref(false)
const error = ref('')
const pairing = ref<Pair>()
const commandDetails = ref<HTMLDetailsElement>()
const commandText = ref<HTMLTextAreaElement>()
const command = computed(() => {
  const value = pairing.value?.install_command
  return typeof value === 'string' && value.trim() && !/[\r\n]/.test(value) ? value : ''
})
const copied = ref('')
let timer = 0
const titles = { add: '添加分机', rename: '重命名分机', pair: '重新生成安装命令', revoke: '撤销分机' }
const title = computed(() => command.value ? '分机安装命令' : pairing.value ? '分机配对信息' : titles[action.value])
const descriptions = {
  add: '为服务器设置一个便于识别的名称，用于登录通知和历史记录。',
  rename: '修改后，登录通知和历史记录将显示新名称。',
  pair: '生成后，原安装命令和配对码将立即失效。',
  revoke: '撤销后，该分机将无法上报登录事件。历史记录仍会保留，此操作不可恢复。',
}
function show(kind: Action, node?: Server) {
  action.value = kind
  selected.value = node
  name.value = node?.name ?? ''
  hardening.value = true
  pairing.value = undefined
  error.value = copied.value = ''
  open.value = true
}
defineExpose({ show })
function close() {
  if (busy.value) return
  open.value = false
  pairing.value = undefined
  copied.value = ''
}
async function copy(value: string, key: string) {
  try {
    await navigator.clipboard.writeText(value)
    copied.value = key
    error.value = ''
    clearTimeout(timer)
    timer = window.setTimeout(() => copied.value = '', 1800)
  } catch {
    if (key === 'command' && commandDetails.value) {
      commandDetails.value.open = true
      commandText.value?.focus()
      commandText.value?.select()
    }
    error.value = '无法自动复制，请选中文本手动复制。'
  }
}
onBeforeUnmount(() => clearTimeout(timer))
async function submit() {
  if (busy.value || pairing.value) return
  const kind = action.value
  const withName = kind === 'add' || kind === 'rename'
  if (withName && !name.value.trim()) { error.value = '请填写分机名称。'; return }
  busy.value = true
  error.value = ''
  try {
    const path = kind === 'add' ? 'nodes' : 'nodes/' + selected.value!.id + '/' + kind
    const issuing = kind === 'add' || kind === 'pair'
    const reply = await api<Pair>(path, {
      ...(withName ? { name: name.value.trim() } : {}),
      ...(issuing ? { hardening: hardening.value } : {}),
    })
    if (issuing) pairing.value = reply
    else open.value = false
    emit('updated')
  } catch (e) { error.value = errorText(e) }
  finally { busy.value = false }
}
</script>
<template>
  <Dialog :open="open" @update:open="!$event && close()">
    <DialogContent class="max-h-[90dvh] grid-cols-1 overflow-y-auto rounded-xl p-5 sm:max-w-[460px] sm:p-6">
      <DialogHeader class="text-left">
        <DialogTitle class="flex items-center gap-2 pr-6"><Terminal v-if="command" class="size-5 text-primary"/><KeyRound v-else-if="pairing" class="size-5 text-primary"/><ShieldAlert v-else-if="action==='revoke'" class="size-5 text-destructive"/>{{ title }}</DialogTitle>
        <DialogDescription class="pt-1 leading-relaxed">
          <template v-if="command">为 <strong class="break-all text-foreground">{{ name.trim() }}</strong> 配对。推荐独立验签安装，双平台接入请勿使用旧版总控下载命令。</template>
          <template v-else-if="pairing">当前总控未提供安装命令，请使用下方信息手动配对。</template>
          <template v-else>{{ descriptions[action] }}</template>
        </DialogDescription>
      </DialogHeader>
      <template v-if="pairing">
        <p class="flex items-center gap-1.5 text-xs text-muted-foreground">
          <Clock3 class="size-3.5 shrink-0"/>有效期 10 分钟，仅可使用一次 · 北京时间 {{ clock(pairing.expires).slice(11) }} 到期
        </p>
        <p v-if="pairing.hardening !== undefined" class="-mt-1 text-xs text-muted-foreground">
          SSH 防护：{{ pairing.hardening ? '新装时尝试启用 Fail2ban' : '跳过 Fail2ban' }}
        </p>
        <NodeSources kind="ssh" :skip-hardening="pairing.hardening === false" />
        <Button v-if="command" variant="outline" class="h-10 w-full" aria-label="复制安装命令" @click="copy(command, 'command')">
          <template v-if="copied === 'command'"><Check/>已复制安装命令</template><template v-else><Copy/>旧版仅 SSH · 信任总控下载</template>
        </Button>
        <details v-if="command" ref="commandDetails" class="min-w-0 border-t pt-3 text-sm">
          <summary class="cursor-pointer font-medium text-muted-foreground hover:text-foreground">查看完整命令</summary>
          <textarea ref="commandText" :value="command" aria-label="安装命令" readonly spellcheck="false"
            class="mt-3 block h-60 min-w-0 w-full resize-none rounded-lg border border-slate-800 bg-[#101c20] p-3.5 font-mono text-xs leading-5 break-all text-teal-100 focus-visible:outline-2 focus-visible:outline-ring"
            @click="commandText?.select()" @focus="commandText?.select()" />
        </details>
        <details class="min-w-0 border-t pt-3 text-sm" open>
          <summary class="cursor-pointer font-medium text-muted-foreground hover:text-foreground">独立验签安装 · 推荐</summary>
          <p class="mt-3 text-xs leading-relaxed text-muted-foreground">先在本地验证独立发布签名。双平台使用 <code>--both</code>，仅 SSH 用 <code>--signed-ssh</code>{{ pairing.hardening === false ? '，附加 --no-hardening' : '' }}。DNS 配对码另行生成。</p>
          <div v-for="field in [{ key: '总控地址', value: pairing.public_url },{ key: '一次性配对码', value: pairing.code }]" :key="field.key" class="mt-3">
            <div class="mb-1.5 font-medium">{{ field.key }}</div>
            <div class="flex items-center gap-2 rounded-lg border bg-muted/60 px-3 py-1.5">
              <code class="min-w-0 flex-1 select-all text-xs break-all">{{ field.value }}</code>
              <Button variant="ghost" size="icon-sm" :aria-label="'复制'+field.key" @click="copy(field.value, field.key)"><Check v-if="copied===field.key" class="text-primary"/><Copy v-else/></Button>
            </div>
          </div>
        </details>
        <Button :variant="command ? 'outline' : 'default'" @click="close">完成</Button>
      </template>
      <form v-else @submit.prevent="submit">
        <template v-if="action==='add'||action==='rename'">
          <Label for="server-name" class="my-2">分机名称</Label>
          <Input id="server-name" v-model="name" placeholder="例如：香港-01" autofocus required maxlength="128" />
        </template>
        <p v-else class="rounded-md bg-muted p-3 text-sm font-semibold break-all">{{ selected?.name }}</p>
        <div v-if="action==='add' || action==='pair'" class="mt-4 rounded-lg border bg-muted/40 p-3.5">
          <label class="flex cursor-pointer items-center gap-2 text-sm font-medium">
            <input id="hardening" v-model="hardening" type="checkbox" aria-describedby="hardening-hint" class="size-4 cursor-pointer accent-primary" :disabled="busy"/>
            自动启用 Fail2ban
          </label>
          <p id="hardening-hint" class="mt-1.5 pl-6 text-xs leading-relaxed text-muted-foreground">
            新装时尝试从系统软件源安装，仅防护 SSH。同一 IP 在 10 分钟内登录失败 5 次，临时封禁 10 分钟。不覆盖已有配置，不修改 SSH 配置。
          </p>
        </div>
        <DialogFooter class="mt-6 flex-row justify-end gap-2">
          <Button type="button" variant="outline" :disabled="busy" @click="close">取消</Button>
          <Button :variant="action==='revoke'?'destructive':'default'" :disabled="busy"><LoaderCircle v-if="busy" class="animate-spin"/>{{ action==='revoke'?'确认撤销':action==='rename'?'保存名称':action==='pair'?'重新生成安装命令':'生成安装命令' }}</Button>
        </DialogFooter>
      </form>
      <p v-if="error" class="text-sm text-destructive" role="alert">{{ error }}</p>
    </DialogContent>
  </Dialog>
</template>
