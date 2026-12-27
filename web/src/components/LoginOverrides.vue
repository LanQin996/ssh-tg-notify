<script setup lang="ts">
import { computed, ref } from 'vue'
import { Button } from '@/components/ui/button'
import type { LoginFlag, LoginOverride, Server, Settings } from '@/lib/api'
import { newOverride, policyOptions, targetKey } from '@/lib/loginPolicy'

const props = defineProps<{
  nodes: Server[]
  rules: Settings['login_rules']
  alerts: readonly { key: LoginFlag; title: string }[]
  saving: boolean
}>()
const items = defineModel<LoginOverride[]>({ required:true })
const selected = ref('')
const options = computed(() => policyOptions(props.nodes, items.value))
const configured = computed(() => new Map(items.value.map(item => [targetKey(item.target), item])))
const current = computed(() => configured.value.get(selected.value))
const group = computed(() => {
  const target = current.value?.target
  if (!target || !('node' in target)) return
  const team = props.nodes.find(n => n.id === target.node)?.team
  return team ? configured.value.get(targetKey({ team })) : undefined
})
const periods = [{ key:'unusual', title:'非常用时段' }, { key:'quiet', title:'免打扰时段' }] as const
function hours(key: 'unusual' | 'quiet'): [number, number] {
  const pair = group.value?.[key]
  return pair ? [...pair] : [props.rules[`${key}_start`], props.rules[`${key}_end`]]
}
function add() {
  const choice = options.value.get(selected.value)
  if (choice && !current.value && items.value.length < 64) items.value = [...items.value, newOverride(choice.target)]
}
function remove() {
  items.value = items.value.filter(i => i !== current.value)
  if (!options.value.has(selected.value)) selected.value = ''
}
</script>

<template>
  <fieldset class="mx-5 grid min-w-0 gap-3 border-t py-4 text-sm" :disabled="saving">
    <div class="flex items-center justify-between gap-2">
      <strong class="font-medium">分组与分机策略</strong>
      <span class="text-xs text-muted-foreground">{{items.length}} / 64</span>
    </div>
    <p class="text-xs leading-5 text-muted-foreground">逐项继承：全局 → 当前分组 → 单台分机。分组变更后自动切换，仅影响新登录。</p>
    <div class="flex min-w-0 items-center gap-2">
      <select v-model="selected" class="min-w-0 flex-1" aria-label="选择策略目标">
        <option value="">{{ options.size ? '选择分组或分机' : '暂无分组或分机' }}</option>
        <option v-for="[key, option] of options" :key="key" :value="key">{{ configured.has(key) ? '已配置 · ' : '' }}{{option.label}}</option>
      </select>
      <Button v-if="current" type="button" size="sm" variant="outline" @click="remove">移除策略</Button>
      <Button v-else type="button" size="sm" variant="outline" :disabled="!options.has(selected) || items.length >= 64" @click="add">添加策略</Button>
    </div>
    <div v-if="current" :key="selected" class="grid min-w-0 gap-3 rounded-lg border p-3">
      <label v-for="alert in alerts" :key="alert.key" class="flex flex-wrap items-center justify-between gap-2">
        {{alert.title}}
        <select v-model="current[alert.key]">
          <option :value="null">继承（{{ (group?.[alert.key] ?? rules[alert.key]) ? '开' : '关' }}）</option>
          <option :value="true">开启</option><option :value="false">关闭</option>
        </select>
      </label>
      <label class="flex items-center gap-2">
        <input type="checkbox" :checked="current.trusted != null"
          @change="current.trusted = current.trusted == null ? (group?.trusted ?? rules.trusted) : null"/>
        替换可信 IP / CIDR
      </label>
      <textarea v-if="current.trusted != null" v-model="current.trusted" rows="3" aria-label="独立可信地址"
        class="w-full min-w-0 rounded-md border bg-transparent p-2 font-mono text-sm" placeholder="留空即不信任任何地址"/>
      <pre v-else class="max-h-24 overflow-auto rounded-md bg-muted p-2 text-xs">{{ (group?.trusted ?? rules.trusted) || '未配置可信地址' }}</pre>
      <p class="text-xs leading-5 text-muted-foreground">勾选后整份替换，留空即清空；取消勾选恢复继承。每行一个 IP 或规范网段，最多 32 行。</p>
      <div v-for="period in periods" :key="period.key" class="flex flex-wrap items-center justify-between gap-2">
        <label class="flex items-center gap-2">
          <input type="checkbox" :checked="current[period.key] != null"
            @change="current[period.key] = current[period.key] ? null : hours(period.key)"/>
          {{period.title}}
        </label>
        <div v-if="current[period.key]" class="flex items-center gap-1">
          <select v-for="idx in ([0,1] as const)" :key="idx" v-model.number="current[period.key]![idx]"
            :aria-label="period.title + (idx ? '结束' : '开始')">
            <option v-for="h in 24" :key="h" :value="h-1">{{ String(h-1).padStart(2,'0') }}:00</option>
          </select>
        </div>
        <span v-else class="text-xs text-muted-foreground">继承 {{hours(period.key).join(':00 至 ')}}:00</span>
      </div>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <label class="flex items-center gap-2">
          <input type="checkbox" :checked="current.merge_minutes != null"
            @change="current.merge_minutes = current.merge_minutes == null ? (group?.merge_minutes ?? rules.merge_minutes) : null"/>
          合并普通登录
        </label>
        <label v-if="current.merge_minutes != null">
          <input v-model.number="current.merge_minutes" type="number" class="w-16 rounded-md border p-1" min="0" max="60" required/> 分钟
        </label>
        <span v-else class="text-xs text-muted-foreground">继承 {{group?.merge_minutes ?? rules.merge_minutes}} 分钟</span>
      </div>
    </div>
  </fieldset>
</template>

<style scoped>
select { background:var(--background); border:1px solid var(--input); padding:6px; border-radius:6px; }
</style>
