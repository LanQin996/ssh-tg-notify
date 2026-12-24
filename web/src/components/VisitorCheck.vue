<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { Check, LoaderCircle, MessageCircle, RotateCcw, ShieldAlert, ShieldCheck } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import TurnstileWidget from './TurnstileWidget.vue'

import { takeInitData, telegramEvent } from '@/lib/telegram'
let initData = takeInitData()
document.title = '私聊验证 · Telegram'
const challenge = ref<{site_key:string; cdata:string}>()
const busy = ref(false)
const passed = ref(false)
const validUntil = ref('')
const allowMedia = ref(false)
const error = ref('')
const retry = ref(false)
const manualClose = ref(false)
function bridge(event: 'web_app_ready' | 'web_app_close') {
  if (!telegramEvent(event) && event === 'web_app_close') manualClose.value=true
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
    } else if (data?.verified === true) {
      validUntil.value = new Date(data.expires * 1000).toLocaleString('zh-CN', {
        timeZone: 'Asia/Shanghai', month: 'long', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false,
      })
      allowMedia.value = data.allow_media === true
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
      <h1 class="text-[22px] font-semibold">{{ passed ? '验证已通过' : '私聊人机验证' }}</h1>
      <div v-if="passed" class="mt-3 text-sm leading-6 text-muted-foreground">
        <p>有效至 {{ validUntil }}（北京时间）</p>
        <div class="mt-5 rounded-xl bg-muted p-4 text-left">
          <strong class="text-foreground">下一步：返回聊天，发送你的问题</strong>
          <p class="mt-2">验证前的消息没有转发，请重新发送。{{allowMedia?'可以发送文字、图片、语音或文件。':'当前仅支持文字。'}}</p>
          <p class="mt-2">首次转发成功后，机器人会提示「消息已转交管理员」。管理员的回复也会出现在同一对话里。</p>
        </div>
      </div>
      <p v-else-if="error" class="mt-3 text-sm leading-6 text-muted-foreground" role="alert">{{ error }}</p>
      <p v-else class="mt-3 text-sm leading-6 text-muted-foreground">请完成下方验证，看到「验证已通过」后返回聊天发送消息。<br>无需输入密码或 Telegram 登录码。</p>
      <div class="mt-6">
        <Button v-if="retry" class="h-10 w-full" @click="request()"><RotateCcw/>重试</Button>
        <Button v-else-if="passed || error" class="h-10 w-full" @click="bridge('web_app_close')"><MessageCircle/>{{passed?'返回聊天，发送消息':'返回聊天'}}</Button>
        <TurnstileWidget v-else-if="challenge" v-show="!busy" :site-key="challenge.site_key" :cdata="challenge.cdata" action="tg_chat" @proof="value => value && request(value)"/>
        <p v-if="busy" class="flex h-[65px] items-center justify-center gap-2 text-sm text-muted-foreground" role="status"><LoaderCircle class="size-4 animate-spin"/>正在验证…</p>
      </div>
      <p v-if="manualClose" class="mt-3 text-xs text-muted-foreground">请关闭当前页面，返回机器人对话。</p>
    </section>
  </main>
</template>
