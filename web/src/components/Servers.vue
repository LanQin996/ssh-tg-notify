<script setup lang="ts">
import { computed, ref } from 'vue'
import { Ellipsis, FileClock, KeyRound, Pencil, Search, Server, Unplug } from '@lucide/vue'
import { Card } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger, DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Dialog, DialogContent, DialogTitle, DialogHeader, DialogDescription } from '@/components/ui/dialog'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Select, SelectTrigger, SelectContent, SelectValue, SelectItem } from '@/components/ui/select'
import { ago, api, errorText, clock, labels, type Overview, type Server as Machine } from '@/lib/api'
import StatePill from './StatePill.vue'
const props=defineProps<{ data: Overview; initial: string }>()
const emit=defineEmits<{ edit: [kind:'rename'|'revoke'|'pair', item:Machine]; logs: [id:number]; updated:[] }>()
const search=ref('')
const state=ref(props.initial)
const team=ref('')
const teams=computed(()=>Array.from(new Set(props.data.nodes.map(n=>n.team).filter(Boolean))).sort())
const visible=computed(()=>props.data.nodes.filter(n=>(!team.value||team.value===n.team)&&(state.value==='all'||state.value===n.status) && [n.name,n.hostname,n.os,n.team].join(' ').toLowerCase().includes(search.value.toLowerCase().trim())))
const selected=ref<Machine>()
const saving=ref(false)
const error=ref('')
async function save(){
  if(!selected.value)return
  const {id,team,login,offline,recovery}=selected.value
  saving.value=true;error.value=''
  try{
    await api('nodes/'+id+'/policy',{team,login,offline,recovery})
    selected.value=undefined;emit('updated')
  }catch(e){error.value=errorText(e)}finally{saving.value=false}
}
</script>
<template>
  <Card class="surface gap-0 overflow-hidden py-0">
    <div class="flex flex-wrap items-center gap-3 p-5">
      <div class="relative w-full max-w-[300px] flex-1"><Search class="form-icon"/><Input v-model="search" class="pl-10" placeholder="搜索名称、主机名或系统" aria-label="搜索分机"/></div>
      <Select v-model="state"><SelectTrigger aria-label="分机状态"><SelectValue/></SelectTrigger><SelectContent><SelectItem value="all">全部状态</SelectItem><SelectItem v-for="(value,key) of labels" :key="key" :value="key">{{ value }}</SelectItem></SelectContent></Select>
      <select v-model="team" class="h-9 max-w-44 rounded-lg border bg-card px-3 text-sm" aria-label="筛选分组"><option value="">全部分组</option><option v-for="name in teams" :key="name">{{name}}</option></select>
      <span class="ml-auto text-xs text-muted-foreground">共 {{ visible.length }} 台</span>
    </div>
    <Table class="server-table">
      <TableHeader><TableRow><TableHead>分机名称</TableHead><TableHead class="hidden sm:table-cell">系统</TableHead><TableHead>状态</TableHead><TableHead class="hidden md:table-cell">最后心跳</TableHead><TableHead class="text-right">操作</TableHead></TableRow></TableHeader>
      <TableBody>
        <TableRow v-for="node in visible" :key="node.id">
          <TableCell><div class="flex items-center gap-3"><span class="server-icon"><Server/></span><div class="min-w-0"><span class="block max-w-[230px] truncate font-medium">{{ node.name }}</span><small class="cell-sub">#{{ node.id }} · {{ node.hostname || '尚未接入' }}</small></div></div></TableCell>
          <TableCell class="hidden sm:table-cell">{{ node.os || '—' }}<small class="cell-sub">{{node.version?'v'+node.version:'版本未知'}} {{node.version&&node.version!==data.version?'· 与主控不同':''}}</small></TableCell><TableCell><StatePill :status="node.status"/><small class="cell-sub max-w-32 truncate">{{node.team||'未分组'}}{{!node.login?' · 登录静音':''}}</small></TableCell>
          <TableCell class="hidden text-muted-foreground md:table-cell" :title="node.seen?clock(node.seen):''">{{ ago(node.seen,data.now) }}</TableCell>
          <TableCell class="text-right"><DropdownMenu>
            <DropdownMenuTrigger as-child><Button variant="ghost" size="icon-sm" :aria-label="node.name+' 的操作'"><Ellipsis/></Button></DropdownMenuTrigger>
            <DropdownMenuContent align="end" class="w-48">
              <DropdownMenuItem @select="emit('logs',node.id)"><FileClock/>查看登录记录</DropdownMenuItem>
              <template v-if="node.status!=='revoked'">
                <DropdownMenuItem @select="error='';selected={...node}"><Server/>分组与通知</DropdownMenuItem>
                <DropdownMenuItem @select="emit('edit','rename',node)"><Pencil/>重命名</DropdownMenuItem>
                <DropdownMenuItem v-if="node.status==='pending'||node.status==='expired'" @select="emit('edit','pair',node)"><KeyRound/>重新生成安装命令</DropdownMenuItem>
                <DropdownMenuSeparator/><DropdownMenuItem variant="destructive" @select="emit('edit','revoke',node)"><Unplug/>撤销分机</DropdownMenuItem>
              </template>
            </DropdownMenuContent>
          </DropdownMenu></TableCell>
        </TableRow>
      </TableBody>
    </Table>
    <div v-if="!visible.length" class="empty-state"><Server/>暂无符合条件的分机</div>
  </Card>
  <Dialog :open="!!selected" @update:open="!$event && (selected=undefined)">
    <DialogContent v-if="selected" class="sm:max-w-[410px]">
      <DialogHeader><DialogTitle>分组与通知 · {{selected.name}}</DialogTitle><DialogDescription>全局与分机规则都开启才会投递。关闭将取消对应待发消息，不会删除登录记录。</DialogDescription></DialogHeader>
      <form class="grid gap-4" @submit.prevent="save">
        <label>分组<Input v-model.trim="selected.team" list="teams" class="mt-2" placeholder="选择或输入分组，留空取消分组"/></label>
        <datalist id="teams"><option v-for="name in teams" :key="name" :value="name"/></datalist>
        <label><input v-model="selected.login" type="checkbox"/> SSH 登录通知</label>
        <label><input v-model="selected.offline" type="checkbox"/> 分机离线通知</label>
        <label><input v-model="selected.recovery" type="checkbox"/> 恢复在线通知</label>
        <p v-if="error" role="alert" class="text-destructive">{{error}}</p>
        <Button :disabled="saving">保存规则</Button>
      </form>
    </DialogContent>
  </Dialog>
</template>
