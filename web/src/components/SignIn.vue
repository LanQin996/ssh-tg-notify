<script setup lang="ts">
import { ref } from 'vue'
import { ArrowRight, Eye, EyeOff, LoaderCircle, LockKeyhole, ShieldCheck } from '@lucide/vue'
import TurnstileWidget from './TurnstileWidget.vue'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import Brand from './Brand.vue'
import NetworkArt from './NetworkArt.vue'
import ThemeToggle from './ThemeToggle.vue'
import { api, errorText } from '@/lib/api'

const widget = ref<InstanceType<typeof TurnstileWidget>>()
const props = defineProps<{ siteKey: string; notice: string }>()
const emit = defineEmits<{ signedIn: [] }>()
const password = ref('')
const show = ref(false)
const busy = ref(false)
const code = ref('')
const focused = ref(false)
const token = ref('')
const error = ref('')
function inputCode(e: Event) {
  const el = e.target as HTMLInputElement
  el.value = el.value.replace(/\D/g, '').slice(0,6)
  code.value = el.value
}
async function submit() {
  if (busy.value || !token.value || !password.value || code.value.length !== 6) return
  busy.value = true
  error.value = ''
  try {
    await api('login', { password: password.value, code: code.value, turnstile: token.value })
    password.value = ''
    emit('signedIn')
  } catch (e) {
    error.value = errorText(e)
    code.value = ''
    token.value = ''
    widget.value?.reset()
  } finally { busy.value = false }
}
</script>

<template>
  <main class="grid min-h-dvh lg:grid-cols-2">
    <section class="flex min-w-0 flex-col p-5 sm:p-10" aria-labelledby="signin-title">
      <header class="flex items-center justify-between gap-2">
        <Brand />
        <ThemeToggle />
      </header>
      <div class="flex flex-1 items-center justify-center py-10">
        <form class="w-full max-w-[350px]" @submit.prevent="submit">
          <div class="mb-7 text-center">
            <h1 id="signin-title" class="text-[26px] leading-tight font-semibold tracking-tight">登录总控台</h1>
            <p class="mt-2 text-sm leading-6 text-muted-foreground">使用管理员密码和身份验证器动态码登录</p>
          </div>
          <input type="text" name="username" autocomplete="username" value="admin" class="sr-only" tabindex="-1" aria-hidden="true" readonly />
          <Label for="password" class="mb-2.5">管理员密码</Label>
          <div class="relative mb-5">
            <LockKeyhole class="form-icon" />
            <Input id="password" v-model="password" :type="show ? 'text' : 'password'" autocomplete="current-password" required maxlength="128" placeholder="请输入密码" class="h-10 px-11" />
            <button type="button" class="absolute inset-y-0 right-0 px-3.5 text-muted-foreground" :aria-label="show ? '隐藏密码' : '显示密码'" @click="show = !show"><component :is="show ? EyeOff : Eye" class="size-[17px]"/></button>
          </div>
          <Label for="code" class="mb-2.5">动态验证码 <span class="text-xs font-normal text-muted-foreground">2FA</span></Label>
          <div class="otp-group">
            <input id="code" :value="code" required inputmode="numeric" type="text" pattern="[0-9]{6}" autocomplete="one-time-code" aria-label="六位动态验证码" @focus="focused=true" @blur="focused=false" @input="inputCode" />
            <span v-for="n in 6" :key="n" :class="{ active: focused && Math.min(code.length+1,6)===n }" aria-hidden="true">{{ code[n-1] ?? '' }}</span>
          </div>
          <TurnstileWidget ref="widget" class="my-5" :site-key="siteKey" action="login" @proof="token=$event"/>
          <p v-if="error || notice" class="mb-4 text-sm text-destructive" role="alert">{{ error || notice }}</p>
          <Button size="lg" class="w-full" :disabled="busy || !token || !password || code.length !== 6">
            <LoaderCircle v-if="busy" class="animate-spin"/>{{ busy ? '验证中…' : '登录' }}<ArrowRight v-if="!busy"/>
          </Button>
        </form>
      </div>
      <footer class="flex items-center justify-center gap-1.5 text-xs text-muted-foreground lg:justify-start">
        <ShieldCheck class="size-4"/>双重身份验证 · Cloudflare Turnstile
      </footer>
    </section>
    <aside class="relative my-3 mr-3 hidden min-h-[610px] overflow-hidden rounded-2xl bg-zinc-950 text-white lg:flex lg:flex-col">
      <div class="relative flex-1"><NetworkArt /></div>
      <div class="relative px-10 pb-10 xl:px-14 xl:pb-14">
        <div class="mb-4 flex items-center gap-2.5 font-mono text-xs tracking-[.16em] text-zinc-400"><span class="h-px w-7 bg-current"/>SSH-TG NOTIFY</div>
        <h2 class="text-[clamp(24px,2.1vw,40px)] leading-snug font-semibold tracking-tight">SSH 登录监控中心</h2>
        <p class="mt-3 text-sm leading-6 text-zinc-300">集中查看分机状态，登录成功时通过 Telegram 接收通知。</p>
      </div>
    </aside>
  </main>
</template>
