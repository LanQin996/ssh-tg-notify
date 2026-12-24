<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { CircleAlert, LoaderCircle, RefreshCw } from '@lucide/vue'
import { Button } from '@/components/ui/button'

interface Turnstile {
  render(container: HTMLElement, options: Record<string, unknown>): string
  remove(id: string): void
  reset(id: string): void
}
declare global { interface Window { turnstile?: Turnstile } }
const props = defineProps<{ siteKey: string; action: 'login' | 'tg_chat'; cdata?: string }>()
const emit = defineEmits<{ proof: [value: string] }>()
const holder = ref<HTMLDivElement>()
const state = ref<'loading' | 'ready' | 'error'>('loading')
let widget: string | undefined
let script: HTMLScriptElement | undefined
let timer = 0

function failed() {
  emit('proof', '')
  state.value = 'error'
}
function display() {
  if (!holder.value || !window.turnstile) return failed()
  clearTimeout(timer)
  try {
    if (widget) window.turnstile.remove(widget)
    state.value = 'ready'
    widget = window.turnstile.render(holder.value, {
      sitekey: props.siteKey, action: props.action,
      ...(props.cdata ? { cData: props.cdata } : {}),
      size: 'flexible', theme: 'auto', language: 'zh-cn',
      callback: (value: string) => { state.value = 'ready'; emit('proof', value) },
      'error-callback': failed,
      'expired-callback': () => emit('proof', ''),
      'timeout-callback': failed,
    })
  } catch { failed() }
}
function loadWidget() {
  emit('proof', '')
  state.value = 'loading'
  if (window.turnstile) return display()
  if (script) { script.onload = script.onerror = null; script.remove() }
  clearTimeout(timer)
  script = document.createElement('script')
  script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
  script.async = true
  script.onload = display
  script.onerror = failed
  document.head.appendChild(script)
  timer = window.setTimeout(() => { if (state.value === 'loading') failed() }, 15000)
}
function reset() {
  emit('proof', '')
  if (widget) window.turnstile?.reset(widget)
}
defineExpose({ reset })
onMounted(loadWidget)
onBeforeUnmount(() => {
  clearTimeout(timer)
  if (widget) window.turnstile?.remove(widget)
  if (script) script.onload = script.onerror = null
})
</script>
<template>
  <div class="min-h-[65px]">
    <div ref="holder" v-show="state!=='error'" />
    <div v-if="state!=='ready'" class="widget-wait" role="status">
      <template v-if="state==='loading'"><LoaderCircle class="size-4 animate-spin"/>正在加载人机验证…</template>
      <template v-else><CircleAlert class="size-4"/>人机验证加载失败<Button type="button" variant="ghost" size="sm" @click="loadWidget"><RefreshCw/>重试</Button></template>
    </div>
  </div>
</template>
