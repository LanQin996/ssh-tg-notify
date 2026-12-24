<script setup lang="ts">
import { ref } from 'vue'
import { ArrowRight, Eye, EyeOff, LoaderCircle, LockKeyhole, ShieldCheck } from '@lucide/vue'
import TurnstileWidget from './TurnstileWidget.vue'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import Brand from './Brand.vue'
import NetworkArt from './NetworkArt.vue'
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
  <div class="signin">
    <section class="art-pane">
      <Brand />
      <div class="art-body">
        <NetworkArt />
        <h2>SSH 登录监控中心</h2>
        <p>集中管理服务器，追踪每一次登录。</p>
      </div>
      <span class="art-bottom"><i class="live-dot" />SSH-TG Notify <span>/</span> Rust Edition</span>
    </section>
    <main class="signin-side">
      <form class="login-form" @submit.prevent="submit">
        <Brand class="mb-12 lg:hidden" />
        <div class="mb-8">
          <h1 class="text-[28px] font-semibold tracking-tight">登录总控台</h1>
          <p class="mt-2 text-sm text-muted-foreground">使用管理员密码和身份验证器动态码登录</p>
        </div>
        <input type="text" name="username" autocomplete="username" value="admin" class="sr-only" tabindex="-1" aria-hidden="true" readonly />
        <Label for="password" class="mb-2.5">管理员密码</Label>
        <div class="relative mb-6">
          <LockKeyhole class="form-icon" />
          <Input id="password" v-model="password" :type="show ? 'text' : 'password'" autocomplete="current-password" required maxlength="128" placeholder="请输入密码" class="h-11 rounded-lg px-11" />
          <button type="button" class="absolute inset-y-0 right-0 px-3.5 text-muted-foreground" :aria-label="show ? '隐藏密码' : '显示密码'" @click="show = !show"><component :is="show ? EyeOff : Eye" class="size-[17px]"/></button>
        </div>
        <Label for="code" class="mb-2.5">动态验证码 <span class="text-xs font-normal text-muted-foreground">2FA</span></Label>
        <div class="otp-group">
          <input id="code" :value="code" required inputmode="numeric" type="text" pattern="[0-9]{6}" autocomplete="one-time-code" aria-label="六位动态验证码" @focus="focused=true" @blur="focused=false" @input="inputCode" />
          <span v-for="n in 6" :key="n" :class="{ active: focused && Math.min(code.length+1,6)===n }" aria-hidden="true">{{ code[n-1] ?? '' }}</span>
        </div>
        <TurnstileWidget ref="widget" class="mt-6 mb-5" :site-key="siteKey" action="login" @proof="token=$event"/>
        <p v-if="error || notice" class="mb-4 text-sm text-destructive" role="alert">{{ error || notice }}</p>
        <Button class="h-11 w-full rounded-lg text-[15px]" :disabled="busy || !token || !password || code.length !== 6">
          <LoaderCircle v-if="busy" class="animate-spin"/>{{ busy ? '验证中…' : '登录' }}<ArrowRight v-if="!busy"/>
        </Button>
        <div class="mt-6 flex items-center justify-center gap-1.5 text-xs text-muted-foreground"><ShieldCheck class="size-4"/>双重身份验证 · Cloudflare Turnstile</div>
      </form>
    </main>
  </div>
</template>
