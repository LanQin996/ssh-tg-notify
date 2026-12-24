<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Ban, Check, ChevronDown, Copy, ExternalLink, LoaderCircle, ShieldCheck, VolumeX, X } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { clock, type Visitor } from '@/lib/api'
import { takeInitData, telegramEvent } from '@/lib/telegram'

interface Profile extends Visitor {
  name:string|null; username:string|null; note:string; tag:string; first:number; last:number
  history:{action:string;at:number;seconds:number}[]
}
const initData=takeInitData()
document.title='访客管理 · Telegram'
const person=ref<Profile>()
const busy=ref(false)
const error=ref('')
const notice=ref('')
const pending=ref('')
const minutes=ref(30)
const note=ref('')
const tag=ref('')
const title=computed(()=>person.value?.name || (person.value?.username?'@'+person.value.username:'访客'))
const status={normal:'正常',muted:'禁言中',blocked:'已拉黑'}
const labels:Record<string,string>={mute_1h:'禁言 1 小时',mute_24h:'禁言 24 小时',mute_7d:'禁言 7 天',clear:'解除限制',block:'拉黑',reverify:'要求重新验证',save:'保存备注'}
const actionText=(action:string,duration=minutes.value)=> action==='mute'?'禁言 '+duration+' 分钟':labels[action]
const dirty=computed(()=>note.value!==person.value?.note||tag.value!==person.value?.tag)
const canMute=computed(()=>Number.isInteger(minutes.value)&&minutes.value>=1&&minutes.value<=43200)
function close(){ if(!telegramEvent('web_app_close'))notice.value='请关闭此页面，返回机器人对话。' }
async function copy(){
  if(!person.value)return
  try{await navigator.clipboard.writeText(String(person.value.id));notice.value='已复制 TGID'}
  catch{notice.value='请长按数字 ID 复制。'}
}
async function request(action:string){
  if(busy.value)return
  if(!initData){error.value='请在 Telegram 内点击机器人发来的 TGID，或回复访客消息发送 /manage。';return}
  busy.value=true;error.value=notice.value=''
  const payload={init_data:initData,action,...(action==='mute'?{minutes:minutes.value}:{}),...(action==='save'?{note:note.value.trim(),tag:tag.value.trim()}:{})}
  const controller=new AbortController()
  const timer=setTimeout(()=>controller.abort(),12000)
  try {
    const res=await fetch('/?manage',{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',signal:controller.signal,
      headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})
    const result=await res.json().catch(()=>null)
    if(!res.ok || !result?.id){
      if([401,403,410].includes(res.status))person.value=undefined
      error.value=result?.error||'操作未完成，请返回对话重新打开。';return
    }
    if(!person.value||action==='save'||!dirty.value){note.value=result.note;tag.value=result.tag}
    person.value=result
    if(action!=='view')notice.value=action==='save'?'已保存备注与标签':'已更新：'+actionText(action)
  }catch{error.value='无法确认结果，请刷新状态后再操作。'}
  finally{clearTimeout(timer);busy.value=false;pending.value=''}
}
onMounted(()=>{telegramEvent('web_app_ready');void request('view')})
</script>

<template>
  <main class="mini mx-auto grid min-h-dvh max-w-lg content-start gap-3 p-4">
    <header class="flex items-center justify-between"><h1 class="text-lg font-semibold">访客管理</h1><Button variant="ghost" size="icon" aria-label="关闭" @click="close"><X/></Button></header>
    <div v-if="!person && busy" class="grid place-items-center py-16"><LoaderCircle class="animate-spin text-primary"/></div>
    <div v-if="error" role="alert" class="flex items-center justify-between gap-2 rounded-xl border bg-card p-3 text-sm text-destructive">{{error}}<Button variant="outline" size="sm" :disabled="busy" @click="request('view')">刷新</Button></div>
    <div v-if="notice" role="status" class="flex items-center gap-2 text-sm text-primary"><Check class="size-4"/>{{notice}}</div>
    <template v-if="person">
      <section class="grid gap-3 rounded-2xl border bg-card p-4">
        <div class="flex items-center gap-3">
          <span class="grid size-12 shrink-0 place-items-center rounded-full bg-[var(--active)] text-xl font-semibold text-primary">{{Array.from(title)[0]}}</span>
          <div class="min-w-0 flex-1">
            <a class="flex items-center gap-1 font-semibold text-primary" :href="person.username?'https://t.me/'+person.username:'tg://user?id='+person.id" target="_blank" rel="noopener noreferrer"><span class="truncate">{{title}}</span><ExternalLink class="size-3.5 shrink-0"/></a>
            <div class="flex flex-wrap items-center gap-2 text-xs text-muted-foreground"><span v-if="person.username">@{{person.username}}</span><button class="inline-flex select-all items-center gap-1 py-1" aria-label="复制 TGID" @click="copy">{{person.id}} <Copy class="size-3"/></button></div>
          </div>
          <span class="rounded-full bg-muted px-2.5 py-1 text-xs" :class="person.status==='normal'?'text-primary':'text-destructive'">{{status[person.status]}}</span>
        </div>
        <div class="flex flex-wrap items-center gap-1.5 border-t pt-3 text-xs text-muted-foreground"><ShieldCheck class="size-4 text-primary"/>{{person.verified_until?'已验证 · 有效至 '+clock(person.verified_until):'未验证或已过期'}}<span v-if="person.muted_until"> · 禁言至 {{clock(person.muted_until)}}</span></div>
        <div class="grid grid-cols-3 gap-1 rounded-xl bg-muted py-3 text-center text-xs text-muted-foreground">
          <div>近 30 天转发<strong>{{person.received}} 条</strong></div><div>期内首次<strong>{{clock(person.first).slice(5,16)}}</strong></div><div>最近消息<strong>{{clock(person.last).slice(5,16)}}</strong></div>
        </div>
      </section>
      <section class="grid gap-3 rounded-2xl border bg-card p-4">
        <h2 class="flex items-center gap-2 font-medium"><VolumeX class="size-4 text-primary"/>快捷管理<LoaderCircle v-if="busy" class="size-4 animate-spin"/></h2>
        <template v-if="pending">
          <p class="break-words text-sm">确认对 {{title}}（{{person.id}}）执行「{{actionText(pending)}}」？</p>
          <p v-if="pending!=='clear'" class="text-xs text-muted-foreground">此操作将使现有验证失效。限制期间双方均不能转发消息。</p>
          <div class="grid grid-cols-2 gap-2"><Button variant="outline" :disabled="busy" @click="pending=''">取消</Button><Button :variant="pending==='block'?'destructive':'default'" :disabled="busy" @click="request(pending)">确认操作</Button></div>
        </template>
        <template v-else>
          <div v-if="person.status!=='blocked'" class="grid grid-cols-3 gap-2"><Button v-for="key in ['mute_1h','mute_24h','mute_7d']" :key="key" class="px-1 text-xs" variant="outline" :disabled="busy" @click="pending=key">{{labels[key]}}</Button></div>
          <div v-if="person.status!=='blocked'" class="flex items-center gap-2"><Input v-model.number="minutes" type="number" inputmode="numeric" min="1" max="43200" aria-label="自定义禁言分钟数"/><span class="shrink-0 text-xs text-muted-foreground">分钟</span><Button variant="outline" :disabled="busy||!canMute" @click="pending='mute'">自定义禁言</Button></div>
          <div class="flex gap-2">
            <Button v-if="person.status!=='normal'" class="flex-1" :disabled="busy" @click="pending='clear'">解除限制</Button>
            <Button v-else class="flex-1" variant="secondary" :disabled="busy||!person.verified_until" @click="pending='reverify'">要求重新验证</Button>
            <Button v-if="person.status!=='blocked'" variant="outline" class="flex-1 text-destructive" :disabled="busy" @click="pending='block'"><Ban/>拉黑</Button>
          </div>
        </template>
      </section>
      <details class="rounded-2xl border bg-card p-4">
        <summary class="flex cursor-pointer items-center justify-between font-medium">备注与标签<span class="ml-auto mr-2 max-w-36 truncate text-xs text-primary">{{person.tag}}</span><ChevronDown class="size-4"/></summary>
        <form class="mt-3 grid gap-2" @submit.prevent="request('save')"><Input v-model="tag" placeholder="标签（仅管理员可见）" aria-label="标签" maxlength="20"/><Input v-model="note" placeholder="添加备注" aria-label="备注" maxlength="160"/><Button :disabled="busy||!dirty||!!pending">保存备注</Button></form>
      </details>
      <details class="rounded-2xl border bg-card p-4"><summary class="flex cursor-pointer items-center justify-between font-medium">限制记录<ChevronDown class="size-4"/></summary>
        <p v-if="!person.history.length" class="pt-3 text-xs text-muted-foreground">近 30 天暂无记录</p>
        <div v-for="(item,i) in person.history" :key="i" class="mt-3 flex justify-between gap-2 border-t pt-3 text-xs"><span>{{actionText(item.action,item.seconds/60)}}</span><time class="text-muted-foreground">{{clock(item.at)}}</time></div>
      </details>
      <p class="text-center text-xs text-muted-foreground">北京时间 · 窗口有效期 5 分钟</p>
    </template>
  </main>
</template>
<style scoped>
.mini{padding-bottom:calc(1rem + env(safe-area-inset-bottom));grid-template-columns:minmax(0,1fr)}
strong{display:block;color:var(--foreground);margin-top:6px;font-size:12px;font-weight:600;font-variant-numeric:tabular-nums}
</style>
