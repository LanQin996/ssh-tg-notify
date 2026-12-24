<script setup lang="ts">
import { ref, reactive } from 'vue'
import { ArrowRight, Check, ShieldCheck } from '@lucide/vue'
import Brand from './Brand.vue'
import TurnstileWidget from './TurnstileWidget.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api, errorText } from '@/lib/api'
const emit = defineEmits<{done:[]}>()
const domain = location.origin
const stage = ref(0)
const busy = ref(false)
const error = ref('')
const repeat = ref('')
const otp = ref('')
const widget = ref<InstanceType<typeof TurnstileWidget>>()
const form = reactive({code:'',name:'主控',password:'',site_key:'',secret_key:'',proof:''})
const binding = ref<{ticket:string;svg:string;secret:string}>()
async function next() {
  busy.value=true; error.value=''
  try {
    if (stage.value===0) {
      if (!domain.startsWith('https://')) throw Error('请配置 HTTPS 反向代理并通过专用域名打开此页。')
      if (repeat.value!==form.password) throw Error('两次密码不一致。')
    } else if (stage.value===1) {
      binding.value=await api('setup',form)
      form.password=form.secret_key=form.proof=form.code=repeat.value=''
    } else if (stage.value===2) {
      await api('setup/finish',{ticket:binding.value?.ticket,otp:otp.value})
      binding.value=undefined; otp.value=''
    }
    stage.value++
  } catch(e) {error.value=errorText(e); widget.value?.reset()}
  finally {busy.value=false}
}
function login(bot:boolean){
  if(bot)sessionStorage.setItem('ssh-tg-open-bot','1')
  emit('done')
}
</script>
<template>
  <main class="mx-auto grid min-h-dvh w-full max-w-xl content-center gap-6 px-5 py-10">
    <Brand/>
    <ol class="flex gap-2 text-xs text-muted-foreground"><li v-for="(title,i) in ['创建管理员','人机验证','绑定动态码','完成']" :key="title" class="flex-1 border-t-2 pt-2" :class="{'border-primary text-primary':stage>=i}">{{i+1}} · {{title}}</li></ol>
    <form class="grid gap-5 rounded-2xl border bg-card p-6 shadow-sm sm:p-8" @submit.prevent="next">
      <template v-if="stage===0">
        <div><h1 class="text-2xl font-semibold">设置你的主控</h1><p class="mt-2 text-sm text-muted-foreground">先在服务器终端运行以下命令，领取 10 分钟内有效的初始化码。</p></div>
        <code class="break-all rounded-lg bg-muted p-3 text-xs select-all">docker compose exec hub ssh-tg-hub setup-code {{domain}}</code>
        <label>初始化码<Input v-model.trim="form.code" type="password" autocomplete="off" required minlength="64" maxlength="64"/></label>
        <label>主控名称<Input v-model.trim="form.name" required maxlength="64"/></label>
        <label>管理员密码<Input v-model="form.password" required minlength="12" maxlength="128" type="password" autocomplete="new-password" placeholder="12 至 128 个字符"/></label>
        <label>确认密码<Input v-model="repeat" required type="password" autocomplete="new-password"/></label>
      </template>
      <template v-if="stage===1">
        <h1 class="text-xl font-semibold">验证管理域名</h1>
        <p class="text-sm text-muted-foreground">在 Cloudflare Turnstile 中为 {{domain}} 创建站点。管理登录会使用此验证，访客私聊可复用。</p>
        <label>Site Key<Input v-model.trim="form.site_key" autocomplete="off" required/></label>
        <label>Secret Key<Input v-model.trim="form.secret_key" type="password" autocomplete="off" required/></label>
        <TurnstileWidget v-if="form.site_key && form.secret_key" :key="form.site_key" ref="widget" :site-key="form.site_key" action="login" @proof="form.proof=$event"/>
        <Button variant="outline" type="button" :disabled="busy" @click="stage=0;error=''">上一步</Button>
      </template>
      <template v-if="stage===2 && binding">
        <h1 class="text-xl font-semibold">绑定身份验证器</h1>
        <p>用身份验证器扫码，或手动输入下方密钥。不要分享或截图。</p>
        <img class="mx-auto size-48" :src="'data:image/svg+xml;charset=utf-8,'+encodeURIComponent(binding.svg)" alt="动态口令绑定二维码"/>
        <code class="break-all text-center text-sm select-all">{{binding.secret}}</code>
        <label>动态码<Input v-model.trim="otp" required inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6"/></label>
      </template>
      <template v-if="stage===3">
        <ShieldCheck class="size-10 text-primary"/><h1 class="text-2xl font-semibold">主控已就绪</h1>
        <p>请等身份验证器生成下一个动态码后登录。Telegram 可以稍后再配，已接入的分机仍会保存登录记录。</p>
        <Button type="button" @click="login(true)">登录后配置 Telegram <ArrowRight/></Button>
        <Button type="button" variant="outline" @click="login(false)">跳过，前往登录</Button>
      </template>
      <p v-if="error" role="alert" class="text-destructive">{{error}}</p>
      <Button v-if="stage<3" :disabled="busy || (stage===1 && !form.proof)">{{busy?'正在验证…':stage===2?'完成初始化':'下一步'}}<Check v-if="stage===2"/><ArrowRight v-else/></Button>
    </form>
  </main>
</template>
<style scoped>label{display:grid;gap:8px;font-weight:500}</style>
