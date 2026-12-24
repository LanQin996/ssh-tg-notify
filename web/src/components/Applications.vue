<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api, clock, errorText, type Server } from '@/lib/api'
const props=defineProps<{ nodes: Server[]; revision:number }>()
type Summary={id:number; total:number|null; expiring:number; failed:number; seen:number; updated:number}
type Data={origin:string|null;nodes:Summary[]}
const data=ref<Data>(), url=ref(''), ids=ref<number[]>([]),code=ref(''),token=ref(''),error=ref(''),busy=ref(false)
async function load(reset=false){try{const d=await api<Data>('apps');data.value=d;if(reset){url.value=d.origin??'';ids.value=d.nodes.map(s=>s.id)}}catch(e){error.value=errorText(e)}}
async function submit(action:string){if(busy.value||!code.value)return
 if(action!=='create'&&!confirm('确认变更授权？轮换将立即使旧凭据失效，修改范围会重置证书摘要及待发提醒。'))return
 busy.value=true;token.value='';error.value=''
 try{const v=await api<{token?:string}>('apps',{action,origin:url.value,nodes:ids.value,code:code.value});token.value=v.token??'';await load(true)}catch(e){error.value=errorText(e)}finally{code.value='';busy.value=false}}
watch(()=>props.revision,()=>void load());onMounted(()=>void load(true))
</script>
<template><div class="grid gap-5 text-sm lg:grid-cols-2">
 <Card class="gap-4 p-5"><h2 class="font-semibold">LanQin-DNS · {{data?.origin?'已授权':'未关联'}}</h2>
 <p class="text-muted-foreground">仅允许读取所选分机状态、写入证书摘要及固定告警。应用不能查看 SSH 日志或控制服务器。</p>
 <p v-if="error" role="alert" class="text-destructive">{{error}}</p>
 <div v-if="token" class="rounded-lg border bg-muted p-4"><strong>仅展示一次，请在 DNS 面板保存</strong><code class="my-3 block select-all break-all">{{token}}</code><Button variant="outline" @click="token=''">关闭</Button></div>
 <form class="grid gap-4" @submit.prevent="submit(data?.origin?'scope':'create')"><label>DNS 面板 HTTPS 地址<input v-model.trim="url" class="mt-2 w-full rounded-md border bg-background p-2" type="url" required placeholder="https://dns.example.com"></label>
 <fieldset class="grid max-h-60 gap-2 overflow-auto"><legend class="mb-2 font-medium">授权分机 · 默认不选</legend><label v-for="n in nodes.filter(n=>['online','offline'].includes(n.status))" :key="n.id"><input v-model="ids" type="checkbox" :value="n.id" class="mr-2">#{{n.id}} {{n.name}}</label></fieldset>
 <label>动态码<input v-model.trim="code" class="mt-2 w-full rounded-md border bg-background p-2" required pattern="[0-9]{6}" inputmode="numeric" maxlength="6" autocomplete="one-time-code"></label>
 <div class="flex flex-wrap gap-2"><Button :disabled="busy||code.length!==6">{{data?.origin?'更新授权范围':'创建应用'}}</Button><template v-if="data?.origin"><Button type="button" variant="outline" :disabled="busy||code.length!==6" @click="submit('rotate')">轮换凭据</Button><Button type="button" variant="outline" class="text-destructive" :disabled="busy||code.length!==6" @click="submit('revoke')">吊销</Button></template></div></form></Card>
 <Card class="gap-4 p-5"><h2 class="font-semibold">分机 · SSL 证书管理</h2><p v-if="!data?.nodes.length" class="text-muted-foreground">授权后在 DNS 面板手动匹配证书节点，分机无需重新配对。</p>
 <section v-for="s in data?.nodes" :key="s.id" class="space-y-2 border-t pt-4"><h3 class="font-medium">#{{s.id}} {{nodes.find(n=>n.id===s.id)?.name}}</h3><p v-if="s.total===null">等待 DNS 节点关联并同步</p><template v-else><p>授权站点 {{s.total}} · 即将到期 {{s.expiring}} · 异常 {{s.failed}}</p><p class="text-muted-foreground">最近检查 {{s.seen?clock(s.seen):'尚未接入'}} {{Date.now()/1000-s.updated>1800?'· 摘要过期':''}}</p></template></section>
 <a v-if="data?.origin" :href="data.origin+'/#servers'" rel="noreferrer" target="_blank" class="underline underline-offset-4">前往 LanQin-DNS 管理 ↗</a></Card>
</div></template>
