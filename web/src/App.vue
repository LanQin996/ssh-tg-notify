<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { LoaderCircle, ShieldAlert } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import SignIn from '@/components/SignIn.vue'
import Dashboard from '@/components/Dashboard.vue'
import FirstRun from '@/components/FirstRun.vue'
import VisitorCheck from '@/components/VisitorCheck.vue'
import VisitorManage from '@/components/VisitorManage.vue'
import { api, errorText, type Session } from '@/lib/api'

try {
  document.documentElement.classList.toggle('dark', localStorage.getItem('ssh-tg-theme') === 'dark')
} catch { /* Storage may be disabled in embedded browsers. */ }
const visitor = new URLSearchParams(location.search).has('verify')
const manage = new URLSearchParams(location.search).has('manage')
const session = ref<Session>()
const issue = ref('')
const notice = ref('')
function setSession(value: Session) {
  session.value = value
}
async function init() {
  issue.value = ''
  try { setSession(await api<Session>('session')) }
  catch (e) { issue.value = errorText(e) }
}
function expired() {
  if (!session.value?.authenticated) return
  notice.value = '登录已失效，请重新验证。'
  setSession({ ...session.value, authenticated:false })
}
async function signOut() {
  try {
    await api('logout',{})
    notice.value = ''
    setSession({site_key:session.value!.site_key,authenticated:false})
  } catch (e) { issue.value = '退出未完成：' + errorText(e) }
}
function signedIn() {
  notice.value = ''
  setSession({site_key:session.value!.site_key,authenticated:true})
}
onMounted(() => { if (!visitor && !manage) { window.addEventListener('session-ended',expired); void init() } })
onBeforeUnmount(() => window.removeEventListener('session-ended',expired))
</script>
<template>
  <VisitorManage v-if="manage" />
  <VisitorCheck v-else-if="visitor" />
  <main v-else-if="issue || !session" class="grid min-h-dvh place-items-center">
    <div v-if="issue" class="flex max-w-md flex-col items-center gap-5 p-6 text-center"><ShieldAlert/>{{ issue }}<Button @click="session?.authenticated?signOut():init()">重试</Button></div>
    <LoaderCircle v-else class="animate-spin text-primary" aria-label="正在连接总控"/>
  </main>
  <FirstRun v-else-if="session.setup" @done="init"/>
  <SignIn v-else-if="!session.authenticated" :site-key="session.site_key" :notice="notice" @signed-in="signedIn"/>
  <Dashboard v-else @logout="signOut"/>
</template>
