<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { Check, Clock3, Copy, KeyRound, LoaderCircle, ShieldAlert, Terminal } from '@lucide/vue'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Input } from '@/components/ui/input'
import NodeSources from './NodeSources.vue'
import { api, clock, errorText, type Pair, type Server } from '@/lib/api'
import { nextServerName } from '@/lib/serverList'

type Action = 'add' | 'rename' | 'pair' | 'revoke'
const props = defineProps<{ nodes: Server[] }>()
const emit = defineEmits<{ updated: [issued:boolean] }>()
const reconnect = ref(false)
const existingClient = ref(false)
const repairCommand = 'sudo lanqin-node ssh repair'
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
const title = computed(() => {
  if (pairing.value) return existingClient.value ? '换绑现有客户端' : command.value ? '分机安装命令' : '分机配对信息'
  return reconnect.value ? '重新接入分机' : titles[action.value]
})
const descriptions = {
  add: '为服务器设置一个便于识别的名称，用于登录通知和历史记录。',
  rename: '修改后，登录通知和历史记录将显示新名称。',
  pair: '生成后，原安装命令和配对码将立即失效。',
  revoke: '撤销后，该分机将无法上报登录事件。历史记录仍会保留，此操作不可恢复。',
}
function show(kind: Action | 'reconnect', node?: Server) {
  reconnect.value = kind==='reconnect'
  existingClient.value = reconnect.value
  action.value = kind==='reconnect' ? 'add' : kind
  selected.value = node
  name.value = reconnect.value && node ? nextServerName(node.name,props.nodes) : node?.name ?? ''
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
  if (withName && new TextEncoder().encode(name.value.trim()).length>128) { error.value='名称最长 128 字节，请缩短后再试。'; return }
  const taken = withName && props.nodes.find(n=>n.name===name.value.trim() && (kind==='add'||n.id!==selected.value?.id))
  if (taken) { error.value=taken.status==='revoked'?'该名称已用于撤销记录，请换一个名称。':'分机名称已存在，请换一个名称。'; return }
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
    emit('updated',issuing)
  } catch (e) { error.value = errorText(e) }
  finally { busy.value = false }
}
</script>
<template>
  <Dialog :open="open" @update:open="!$event && close()">
    <DialogContent class="max-h-[90dvh] grid-cols-1 overflow-y-auto rounded-xl p-5 sm:max-w-[460px] sm:p-6">
      <DialogHeader class="text-left">
        <DialogTitle class="flex items-center gap-2 pr-6"><Terminal v-if="command" class="size-5 text-primary"/><KeyRound v-else-if="pairing" class="size-5 text-primary"/><ShieldAlert v-else-if="action==='revoke'" class="size-5 text-destructive"/>{{ title }}</DialogTitle>
        <DialogDescription class="pt-1 leading-relaxed [overflow-wrap:anywhere]">
          <template v-if="pairing && existingClient">在原服务器上运行下面的命令，按提示输入总控地址和配对码，换绑至 <strong class="break-all text-foreground">{{name.trim()}}</strong>。</template>
          <template v-else-if="reconnect && !pairing">为「{{selected?.name}}」创建新的分机身份。原凭据不会恢复，历史记录仍在原名称下，新分机的分组、通知与应用授权需重新设置。</template>
          <template v-else-if="command">为 <strong class="break-all text-foreground">{{ name.trim() }}</strong> 配对。复制验签安装命令，在目标服务器执行。</template>
          <template v-else-if="pairing">当前总控未提供安装命令，请使用下方信息手动配对。</template>
          <template v-else>{{ descriptions[action] }}</template>
        </DialogDescription>
      </DialogHeader>
      <template v-if="pairing">
        <p class="flex items-center gap-1.5 text-xs text-muted-foreground">
          <Clock3 class="size-3.5 shrink-0"/>有效期 10 分钟，仅可使用一次 · 北京时间 {{ clock(pairing.expires).slice(11) }} 到期
        </p>
        <div v-if="existingClient" class="grid gap-2">
          <button class="flex items-center justify-between rounded-lg border bg-muted p-3" @click="copy(repairCommand,'repair')"><code class="text-xs select-all">{{repairCommand}}</code><Check v-if="copied==='repair'" class="size-4"/><Copy v-else class="size-4"/></button>
          <p class="text-xs leading-5 text-muted-foreground">适用于已安装 lanqin-node 的独立分机。旧版客户端可在安装目录运行 <code class="select-all">sudo bash install.sh --agent --reconfigure</code>。</p>
        </div>
        <p v-if="!existingClient && pairing.hardening !== undefined" class="-mt-1 text-xs text-muted-foreground">
          SSH 防护：{{ pairing.hardening ? '新装时尝试启用 Fail2ban' : '跳过 Fail2ban' }}
        </p>
        <NodeSources v-if="!existingClient" kind="ssh" :pair="pairing.code" :skip-hardening="pairing.hardening === false" />
        <Button v-if="command && !existingClient" variant="outline" class="h-10 w-full" aria-label="复制安装命令" @click="copy(command, 'command')">
          <template v-if="copied === 'command'"><Check/>已复制安装命令</template><template v-else><Copy/>旧版仅 SSH · 信任总控下载</template>
        </Button>
        <details v-if="command && !existingClient" ref="commandDetails" class="min-w-0 border-t pt-3 text-sm">
          <summary class="cursor-pointer font-medium text-muted-foreground hover:text-foreground">查看完整命令</summary>
          <textarea ref="commandText" :value="command" aria-label="安装命令" readonly spellcheck="false"
            class="mt-3 block h-60 min-w-0 w-full resize-none rounded-lg border border-zinc-800 bg-zinc-950 p-3.5 font-mono text-xs leading-5 break-all text-zinc-100 focus-visible:outline-2 focus-visible:outline-ring"
            @click="commandText?.select()" @focus="commandText?.select()" />
        </details>
        <details class="min-w-0 border-t pt-3 text-sm" :open="existingClient || !command">
          <summary class="cursor-pointer font-medium text-muted-foreground hover:text-foreground">手动配对信息</summary>
          <p v-if="!existingClient" class="mt-3 text-xs leading-relaxed text-muted-foreground">已授权的分机可在 DNS「服务器管理」一键配对。未关联时请使用手动配对。</p>
          <div v-for="field in [{ key: '总控地址', value: pairing.public_url },{ key: '一次性配对码', value: pairing.code }]" :key="field.key" class="mt-3">
            <div class="mb-1.5 font-medium">{{ field.key }}</div>
            <div class="flex items-center gap-2 rounded-lg border bg-muted/60 px-3 py-1.5">
              <code class="min-w-0 flex-1 select-all text-xs break-all">{{ field.value }}</code>
              <Button variant="ghost" size="icon-sm" :aria-label="'复制'+field.key" @click="copy(field.value, field.key)"><Check v-if="copied===field.key" class="text-primary"/><Copy v-else/></Button>
            </div>
          </div>
        </details>
        <Button v-if="reconnect || action==='pair'" variant="link" class="px-0 text-xs" @click="existingClient=!existingClient">{{existingClient?'改用全新安装命令':'已安装客户端？查看换绑步骤'}}</Button>
        <Button :variant="command && !existingClient ? 'outline' : 'default'" @click="close">完成</Button>
      </template>
      <form v-else @submit.prevent="submit">
        <template v-if="action==='add'||action==='rename'">
          <Label for="server-name" class="my-2">{{reconnect?'新分机名称':'分机名称'}}</Label>
          <Input id="server-name" v-model="name" placeholder="例如：香港-01" autofocus required maxlength="128" />
        </template>
        <p v-else class="rounded-md bg-muted p-3 text-sm font-semibold break-all">{{ selected?.name }}</p>
        <fieldset v-if="reconnect" class="mt-5 grid gap-3 text-sm" :disabled="busy">
          <legend class="mb-2 font-medium">目标服务器</legend>
          <label class="flex items-center gap-2"><input v-model="existingClient" type="radio" :value="true" name="client"/>已安装客户端，使用新配对码换绑</label>
          <label class="flex items-center gap-2"><input v-model="existingClient" type="radio" :value="false" name="client"/>未安装客户端，生成安装命令</label>
        </fieldset>
        <div v-if="!existingClient && (action==='add' || action==='pair')" class="mt-4 rounded-lg border bg-muted/40 p-3.5">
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
          <Button :variant="action==='revoke'?'destructive':'default'" :disabled="busy"><LoaderCircle v-if="busy" class="animate-spin"/>{{ existingClient?'生成新配对码':action==='revoke'?'确认撤销':action==='rename'?'保存名称':action==='pair'?'重新生成安装命令':'生成安装命令' }}</Button>
        </DialogFooter>
      </form>
      <p v-if="error" class="text-sm text-destructive" role="alert">{{ error }}</p>
    </DialogContent>
  </Dialog>
</template>
