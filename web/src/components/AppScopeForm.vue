<script setup lang="ts">
import { computed, ref } from 'vue'
import { ArrowRight, Search, ServerOff, X } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import type { Server } from '@/lib/api'
import { canAuthorize, matchesNode, modeNames, panelOrigin, type Policy } from '@/lib/appScope'
import StatePill from './StatePill.vue'

const props = defineProps<{ nodes: Server[]; editing: boolean; unchanged: boolean }>()
const emit = defineEmits<{ next: []; cancel: []; servers: [] }>()
const url = defineModel<string>('url', { required: true })
const ids = defineModel<number[]>('ids', { required: true })
const policy = defineModel<Policy>('policy', { required: true })
const manual = computed(() => policy.value.mode === 'manual')
const excluding = ref(false)
const showBlocked = computed(() => !manual.value || excluding.value)
const selection = computed({
  get: () => showBlocked.value ? policy.value.blocked : ids.value,
  set: (value: number[]) => {
    if (showBlocked.value) {
      policy.value = { ...policy.value, blocked: value }
      ids.value = ids.value.filter(id => !value.includes(id))
    } else ids.value = value
  },
})
const teams = computed(() => [...new Set([...props.nodes.map(n => n.team).filter(Boolean), ...policy.value.teams])].sort())
const modes = ['manual','auto','teams'] as const
const expanded = ref(false)
const query = ref('')
const touched = ref(false)
const invalid = computed(() => !panelOrigin(url.value))
const paired = computed(() => props.nodes.filter(canAuthorize))
const eligible = computed(() => paired.value.filter(n => showBlocked.value || !policy.value.blocked.includes(n.id)))
const available = computed(() => new Set(paired.value.map(n => n.id)))
const missing = computed(() => [...(manual.value ? ids.value : []), ...policy.value.blocked].filter(id => !available.value.has(id)))
const tooMany = computed(() => (manual.value && ids.value.length > 500) || policy.value.blocked.length > 500 || policy.value.teams.length > 500)
const blocked = computed(() => props.unchanged || tooMany.value || missing.value.length > 0 || (policy.value.mode === 'teams' && !policy.value.teams.length))
const results = computed(() => eligible.value.filter(n => matchesNode(n, n.id, query.value)))
const selected = computed(() => new Set(selection.value))
const allChecked = computed(() => results.value.length > 0 && results.value.every(n => selected.value.has(n.id)))
function toggleResults() {
  const next = new Set(selection.value)
  for (const n of results.value) {
    if (allChecked.value) next.delete(n.id)
    else next.add(n.id)
  }
  selection.value = [...next]
}
function submit() {
  touched.value = true
  if (invalid.value) document.getElementById('panel-url')?.focus()
  else if (!blocked.value) emit('next')
}
</script>

<template>
  <form class="grid min-w-0 gap-5 text-sm" novalidate @submit.prevent="submit">
    <div class="grid gap-2">
      <label for="panel-url" class="font-medium">DNS 面板地址</label>
      <Input id="panel-url" v-model="url" type="url" required placeholder="https://dns.example.com"
        aria-describedby="url-help" :aria-invalid="touched && invalid" @blur="touched = true" />
      <p id="url-help" class="text-xs" :class="touched && invalid ? 'text-destructive' : 'text-muted-foreground'">
        {{ touched && invalid ? '请输入有效的 HTTPS 根地址，例如 https://dns.example.com' : '使用 HTTPS 根地址，不含路径、参数或账号信息。' }}
      </p>
    </div>
    <div class="grid min-w-0 gap-2">
      <span class="font-medium">分机授权模式</span>
      <div role="group" aria-label="分机授权模式" class="grid grid-cols-3 rounded-lg bg-muted p-1">
        <button v-for="m in modes" :key="m" type="button" :aria-pressed="policy.mode === m"
          class="rounded-md py-2 text-xs text-muted-foreground aria-pressed:bg-card aria-pressed:font-semibold aria-pressed:text-foreground aria-pressed:shadow-sm sm:text-sm"
          @click="policy.mode = m; excluding = expanded = false; query = ''">{{ modeNames[m] }}</button>
      </div>
      <p class="text-xs leading-5 text-muted-foreground">{{ manual ? '仅授权下方勾选的分机。' : policy.mode === 'teams' ? '仅所选分组的分机可发起申请。移出分组后立即解除授权。' : '包括今后新增的 SSH 分机。分机主动申请时，仅需在 DNS 面板确认一次，不会自动共享全部分机。' }}</p>
      <div v-if="policy.mode === 'teams'" class="flex max-h-32 flex-wrap gap-2 overflow-y-auto">
        <label v-for="team in teams" :key="team" class="flex min-w-0 cursor-pointer items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs has-checked:border-foreground">
          <input v-model="policy.teams" type="checkbox" :value="team" class="accent-primary" /><span class="break-all">{{ team }}</span>
        </label>
        <p v-if="!policy.teams.length" class="w-full text-xs text-[var(--warn)]">{{ teams.length ? '至少选择一个分组。' : '请先在分机管理中设置分组。' }}</p>
      </div>
    </div>
    <div class="grid min-w-0 gap-2" role="group" aria-label="分机名单">
      <div class="flex items-center justify-between gap-2">
        <button v-if="manual" type="button" class="font-medium" :aria-pressed="!excluding" :class="{ 'text-muted-foreground': excluding }" @click="excluding = false; query = ''">授权 {{ ids.length }} 台</button>
        <button type="button" class="text-xs font-medium" :class="showBlocked ? 'text-foreground' : 'text-muted-foreground hover:underline'"
          @click="excluding = true; expanded = !expanded; query = ''">禁止名单 · {{ policy.blocked.length }} 台{{ manual ? '' : expanded ? '　收起' : '　管理' }}</button>
        <span v-if="!manual" class="text-xs text-muted-foreground">优先于自动授权</span>
      </div>
      <template v-if="manual || expanded">
      <p v-if="showBlocked" class="text-xs text-[var(--warn)]">勾选即禁止关联，保存后将移除该分机的现有授权。</p>
      <div v-if="eligible.length" class="overflow-hidden rounded-lg border">
        <div class="flex items-center gap-1 border-b bg-muted/40 px-3 focus-within:ring-2 focus-within:ring-ring/60 focus-within:ring-inset">
          <Search class="size-4 shrink-0 text-muted-foreground" />
          <input v-model="query" class="h-10 min-w-0 flex-1 px-1 outline-none" placeholder="搜索名称、主机名、分组或 ID" aria-label="搜索可授权分机" @keydown.enter.prevent />
          <Button v-if="query" type="button" variant="ghost" size="icon-xs" aria-label="清空搜索" @click="query = ''"><X /></Button>
          <button type="button" class="shrink-0 text-xs font-medium hover:underline disabled:opacity-50" :disabled="!results.length" @click="toggleResults">
            {{ allChecked ? '取消全选' : '全选' }}{{ query.trim() ? '结果' : '' }}
          </button>
        </div>
        <div class="max-h-60 divide-y overflow-y-auto overscroll-contain" :class="{ 'max-h-[30dvh]!': editing }">
          <label v-for="n in results" :key="n.id" class="flex cursor-pointer items-center gap-3 px-3 py-2.5 hover:bg-muted/60 has-checked:bg-muted/50">
            <input v-model="selection" type="checkbox" :value="n.id" class="size-4 shrink-0" :class="showBlocked ? 'accent-destructive' : 'accent-primary'" />
            <span class="min-w-0 flex-1">
              <span class="block truncate font-medium" :title="n.name">{{ n.name }}</span>
              <span class="block truncate text-xs text-muted-foreground">#{{ n.id }}{{ n.team ? ' · ' + n.team : '' }}{{ n.hostname ? ' · ' + n.hostname : '' }}</span>
            </span>
            <StatePill :status="n.status" />
          </label>
          <p v-if="!results.length" class="p-6 text-center text-muted-foreground">没有匹配的分机</p>
        </div>
      </div>
      <div v-else class="flex flex-col items-center gap-2 rounded-lg border border-dashed py-6 text-muted-foreground">
        <ServerOff class="size-6" />{{ paired.length ? '所有分机均在禁止名单中' : '暂无已配对的分机' }}
        <Button v-if="!editing" type="button" variant="outline" size="sm" @click="emit('servers')">前往分机管理</Button>
      </div>
      </template>
      <p v-if="missing.length" role="alert" class="text-xs text-destructive">
        已选分机中有 {{ missing.length }} 台不再可用。
        <button type="button" class="underline" @click="ids = ids.filter(id => available.has(id)); policy.blocked = policy.blocked.filter(id => available.has(id))">移除不可用分机</button>
      </p>
      <p v-else-if="tooMany" role="alert" class="text-xs text-destructive">每份名单最多 500 项，请减少选择。</p>
      <p v-else-if="manual && !ids.length && !excluding" class="text-xs text-muted-foreground">未选择分机，应用将无法读取任何分机状态。</p>
    </div>
    <div class="flex items-center justify-end gap-2">
      <Button v-if="editing" type="button" variant="outline" @click="emit('cancel')">取消</Button>
      <Button type="submit" :disabled="blocked" :class="{ 'max-sm:w-full': !editing }">下一步<ArrowRight /></Button>
    </div>
  </form>
</template>
