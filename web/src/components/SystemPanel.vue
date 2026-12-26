<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { DatabaseBackup, RefreshCw, ShieldCheck, Trash2 } from '@lucide/vue'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { api, clock, errorText } from '@/lib/api'
interface SystemInfo {
  days:number;version:string
  audit:{at:number;action:string;node:number|null}[]
  snapshots:{id:string;at:number;bytes:number}[]|null
  snapshot_limit:number
}
const props=defineProps<{revision:number}>()
const emit=defineEmits<{updated:[]}>()
const data=ref<SystemInfo>()
const slots=computed(()=>Math.max(0,(data.value?.snapshot_limit??0)-(data.value?.snapshots?.length??0)))
const totalBytes=computed(()=>data.value?.snapshots?.reduce((total,item)=>total+item.bytes,0)??0)
const mib=(bytes:number)=>(bytes/1048576).toFixed(2)+' MiB'
const days=ref(30)
const code=ref('')
const busy=ref(false)
const error=ref('')
const message=ref('')
const current=ref('')
const password=ref('')
const confirmPassword=ref('')
async function load(){
  try {
    const next=await api<SystemInfo>('system')
    if(!data.value||days.value===data.value.days)days.value=next.days
    data.value=next
  }catch(e){error.value=errorText(e)}
}
watch(()=>props.revision,load,{immediate:true})
function newer(tag:string,version:string){
  const parts=tag.replace(/^v/,'').split('.').map(Number)
  for(const [i,n] of version.split('.').map(Number).entries())if(parts[i]!==n)return parts[i]>n
  return false
}
async function change(action:string,id=''){
  if(!data.value||busy.value)return
  if(action==='password'&&password.value!==confirmPassword.value){error.value='两次输入的新密码不一致。';return}
  if(action==='retention'&&days.value<data.value.days&&!confirm('缩短保留期会立即清理过期记录，建议先创建快照。继续吗？'))return
  if(action==='restore'&&!confirm('确认恢复 '+id+'？\n\n预检查通过后会创建回滚快照，恢复分机名称、规则和保留期，合并历史登录，取消待发通知并退出登录。\n\n当前 LanQin-DNS 应用授权将被解除，证书摘要和配对申请会被清除，恢复后需要重新关联。'))return
  if(action==='delete_snapshot'&&!confirm('永久删除本机快照 '+id+'？\n\n仅删除这一份快照，不影响运行中的数据。删除后无法撤销。'))return
  busy.value=true;error.value=message.value=''
  try{
    const result=await api<{id?:string;tag?:string}>('system',action==='updates'?{action}:action==='password'?{action,code:code.value,current:current.value,password:password.value}:{action,code:code.value,id,days:days.value})
    if(result.tag)message.value=(newer(result.tag,data.value.version)?'发现新版本：':'最新发布：')+result.tag
    else if(action==='restore'||action==='password')location.reload()
    else{
      message.value=action==='backup'?'快照已创建：'+result.id:
        action==='delete_snapshot'?'快照已删除：'+result.id:'保留期限已更新。'
      await load()
      emit('updated')
    }
  }catch(e){error.value=errorText(e)}finally{busy.value=false;if(action!=='updates')code.value=''}
}
</script>
<template>
  <div class="grid min-w-0 gap-4">
    <p v-if="error" role="alert" class="error-panel">{{error}}</p>
    <p v-if="message" role="status" class="break-all text-primary">{{message}}</p>
    <template v-if="data">
      <Card class="surface flex flex-wrap items-center justify-between gap-4 p-5 sm:flex-row">
        <div><h2 class="flex items-center gap-2 text-base font-semibold"><ShieldCheck class="size-5 text-primary"/>SSH-TG Hub · v{{data.version}}</h2>
        <p class="mt-2 text-xs text-muted-foreground">管理员 · 密码、动态口令与 Turnstile 已启用 · 会话最长 8 小时</p></div>
        <Button variant="outline" :disabled="busy" @click="change('updates')"><RefreshCw/>检查 GitHub 更新</Button>
      </Card>
      <details class="rounded-xl border bg-card p-5">
        <summary class="cursor-pointer font-medium">账户安全 · 修改管理员密码</summary>
        <form class="mt-4 grid max-w-md gap-3" @submit.prevent="change('password')">
          <Input v-model="current" type="password" autocomplete="current-password" aria-label="当前密码" placeholder="当前密码" required/>
          <Input v-model="password" type="password" autocomplete="new-password" aria-label="新密码" placeholder="新密码，12 至 128 个字符" minlength="12" maxlength="128" required/>
          <Input v-model="confirmPassword" type="password" autocomplete="new-password" aria-label="确认新密码" placeholder="确认新密码" required/>
          <Input v-model.trim="code" required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" aria-label="动态码" placeholder="新的 6 位动态码"/>
          <Button :disabled="busy">修改密码并退出所有会话</Button>
        </form>
      </details>
      <div class="grid min-w-0 items-start gap-4 xl:grid-cols-2">
        <Card class="surface min-w-0 gap-0 py-0">
          <div class="section-title"><h2>数据管理</h2></div>
          <div class="grid gap-4 border-t p-5">
            <label for="system-code">敏感操作验证</label><Input id="system-code" v-model.trim="code" maxlength="6" inputmode="numeric" autocomplete="one-time-code" placeholder="每次操作前输入新的 6 位动态码"/>
            <p>登录与投递记录保留期 · 当前 {{data.days}} 天</p>
            <div class="flex flex-wrap gap-2"><Button v-for="n in [7,30,90,180]" :key="n" :variant="days===n?'default':'outline'" @click="days=n">{{n}} 天</Button></div>
            <Button :disabled="busy||code.length!==6||days===data.days" variant="outline" @click="change('retention')">保存保留期</Button>
          </div>
          <div class="section-title border-t"><h2>本机快照</h2><Button size="sm" :disabled="busy||code.length!==6||!data.snapshots||slots<=1" @click="change('backup')"><DatabaseBackup/>创建备份</Button></div>
          <div v-if="data.snapshots" class="grid gap-2 px-5 pb-5 text-xs leading-5 text-muted-foreground">
            <p class="font-medium tabular-nums text-foreground">已用 {{data.snapshots.length}} / {{data.snapshot_limit}} 份 · 共 {{mib(totalBytes)}} · 剩余 {{slots}} 个名额</p>
            <p v-if="!slots" role="alert" class="text-destructive">快照已满，请先删除旧快照，为在线恢复腾出至少一个名额。</p>
            <p v-else-if="slots===1" role="status" class="font-medium text-foreground">最后一个名额预留给恢复前的自动备份。</p>
            <p>快照保存在主控数据目录 snapshots/，不经浏览器下载。恢复会合并登录记录，解除 DNS 应用授权，不回滚分机凭据、撤销状态或机器人。分机配对发生变化时须离线恢复。</p>
          </div>
          <p v-else class="px-5 pb-5 text-xs text-muted-foreground">快照目录不可用。</p>
          <div v-for="item in data.snapshots" :key="item.id" class="flex flex-wrap items-center justify-between gap-2 border-t px-5 py-3">
            <div>{{clock(item.at)}}<small class="cell-sub">{{mib(item.bytes)}} · {{item.id.slice(11,19)}}</small></div>
            <div class="flex gap-1">
              <Button size="sm" variant="outline" :disabled="busy||code.length!==6||!slots" @click="change('restore',item.id)">恢复</Button>
              <Button size="sm" variant="ghost" class="text-destructive" :aria-label="'删除快照 '+item.id" :disabled="busy||code.length!==6" @click="change('delete_snapshot',item.id)"><Trash2/>删除</Button>
            </div>
          </div>
        </Card>
        <Card class="surface gap-0 py-0">
          <div class="section-title"><h2>操作审计</h2><span class="text-xs text-muted-foreground">最近 100 条 · 北京时间</span></div>
          <div class="max-h-[520px] overflow-y-auto"><div v-for="(entry,i) in data.audit" :key="i" class="flex flex-wrap items-center justify-between gap-2 border-t px-5 py-3"><span>{{entry.action}} {{entry.node?'#'+entry.node:''}}</span><time class="text-xs tabular-nums text-muted-foreground">{{clock(entry.at)}}</time></div></div>
          <div v-if="!data.audit.length" class="empty-state">暂无操作</div>
        </Card>
      </div>
    </template>
  </div>
</template>
