<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { Check, LoaderCircle, MessageCircle, RotateCcw, ShieldAlert, ShieldCheck } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import TurnstileWidget from './TurnstileWidget.vue'

// Telegram provides signed Mini App initData in the launch fragment. Strip it
// before loading third-party scripts; never persist it or pass it to Turnstile.
interface TelegramWebApp { initData: string; ready(): void; close(): void }
declare global { interface Window { Telegram?: { WebApp?: TelegramWebApp } } }
let initData = window.Telegram?.WebApp?.initData || new URLSearchParams(location.hash.slice(1)).get('tgWebAppData') || ''
if (location.hash) history.replaceState(null, '', location.pathname + location.search)
document.title = '私聊验证 · Telegram'
const challenge = ref<{site_key:string; cdata:string}>()
const busy = ref(false)
const passed = ref(false)
const validHours = ref(24)
const error = ref('')
const retry = ref(false)
const manualClose = ref(false)
function bridge(event: 'web_app_ready' | 'web_app_close') {
  if (window.Telegram?.WebApp) {
    if (event === 'web_app_ready') window.Telegram.WebApp.ready()
    else window.Telegram.WebApp.close()
    return
  }
  const host = window as Window & {
    TelegramWebviewProxy?: { postEvent: (name: string, data: string) => void }
    external: External & { notify?: (message: string) => void }
  }
  const message = JSON.stringify({ eventType: event, eventData: {} })
  if (host.TelegramWebviewProxy?.postEvent) host.TelegramWebviewProxy.postEvent(event, '{}')
  else if (host.external?.notify) host.external.notify(message)
  else if (window.parent !== window) window.parent.postMessage(message, 'https://web.telegram.org')
  else if (event === 'web_app_close') manualClose.value = true
}
async function request(turnstile?: string) {
  if (busy.value || passed.value) return
  error.value = ''
  retry.value = false
  if (!initData) {
    error.value = '请返回 Telegram，点击机器人发来的「开始人机验证」按钮。'
    return
  }
  busy.value = true
  const controller = new AbortController()
  const timer = window.setTimeout(() => controller.abort(), 15000)
  try {
    const res = await fetch('/?verify', {
      method:'POST', credentials:'omit', cache:'no-store', redirect:'error',
      headers:{ 'Content-Type':'application/json' },
      body: JSON.stringify({ init_data:initData, turnstile }),
      signal: controller.signal,
    })
    const data = await res.json().catch(() => null)
    if (!res.ok) {
      retry.value = ![401,410].includes(res.status)
      error.value = data?.error || '验证失败，请稍后重试。'
      challenge.value = undefined
    } else if (!turnstile && data?.site_key && data?.cdata) {
      challenge.value = data
    } else if (turnstile && data?.verified === true) {
      validHours.value = data.verify_hours ?? 24
      passed.value = true
      initData = ''
      challenge.value = undefined
    } else { throw new Error() }
  } catch {
    challenge.value = undefined
    retry.value = true
    error.value = '无法连接验证服务，请检查网络后重试。'
  } finally { clearTimeout(timer); busy.value = false }
}
onMounted(() => { bridge('web_app_ready'); void request() })
</script>

<template>
  <main class="grid min-h-dvh place-items-center bg-[var(--canvas)] p-3">
    <section class="surface w-full max-w-[396px] px-4 py-8 text-center sm:px-7" aria-live="polite">
      <div class="mx-auto mb-5 grid size-14 place-items-center rounded-2xl bg-[var(--active)] text-primary">
        <Check v-if="passed" class="size-7"/><ShieldAlert v-else-if="error" class="size-7"/><ShieldCheck v-else class="size-7"/>
      </div>
      <h1 class="text-[22px] font-semibold">{{ passed ? '验证成功' : '私聊人机验证' }}</h1>
      <p v-if="passed" class="mt-3 text-sm leading-6 text-muted-foreground">请返回 Telegram，重新发送你的消息。<br>接下来 {{ validHours }} 小时内无需重复验证。</p>
      <p v-else-if="error" class="mt-3 text-sm leading-6 text-muted-foreground" role="alert">{{ error }}</p>
      <p v-else class="mt-3 text-sm leading-6 text-muted-foreground">完成验证后即可联系管理员。<br>无需输入密码或 Telegram 验证码。</p>
      <div class="mt-6">
        <Button v-if="retry" class="h-10 w-full" @click="request()"><RotateCcw/>重试</Button>
        <Button v-else-if="passed || error" class="h-10 w-full" @click="bridge('web_app_close')"><MessageCircle/>返回聊天</Button>
        <TurnstileWidget v-else-if="challenge" v-show="!busy" :site-key="challenge.site_key" :cdata="challenge.cdata" action="tg_chat" @proof="value => value && request(value)"/>
        <p v-if="busy" class="flex h-[65px] items-center justify-center gap-2 text-sm text-muted-foreground" role="status"><LoaderCircle class="size-4 animate-spin"/>正在验证…</p>
      </div>
      <p v-if="manualClose" class="mt-3 text-xs text-muted-foreground">请关闭当前页面，返回机器人对话。</p>
    </section>
  </main>
</template>
