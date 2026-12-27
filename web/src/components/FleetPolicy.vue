<script setup lang="ts">
import { ref } from 'vue'
import { LoaderCircle } from '@lucide/vue'
import { SwitchRoot, SwitchThumb } from 'reka-ui'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectTrigger, SelectContent, SelectValue, SelectItem } from '@/components/ui/select'
import { api, errorText, type Server } from '@/lib/api'
import { policyPatch, switches, type Draft } from '@/lib/fleetPolicy'

const props = defineProps<{ teams:string[]; ids:number[]; original?:Server }>()
const saving = defineModel<boolean>('saving',{required:true})
const emit = defineEmits<{ cancel:[]; saved:[team?:string] }>()
const error = ref('')
const source = props.original
const changeTeam = ref(!!source)
const changeTags = ref(!!source)
const team = ref(source?.team??'')
const tags = ref(source?.tags.join('，')??'')
const mode = (value?:boolean) => value===undefined?'keep':value?'on':'off'
const rules = ref<Draft>({login:mode(source?.login),offline:mode(source?.offline),recovery:mode(source?.recovery)})
const maintenance = ref('keep')
const minutes = ref(60)

async function save(){
  if (saving.value) return
  error.value=''
  try {
    const patch = policyPatch({
      ...rules.value, team:changeTeam.value?team.value:undefined, tags:changeTags.value?tags.value:undefined,
      minutes:maintenance.value==='keep'?undefined:maintenance.value==='custom'?Number(minutes.value):Number(maintenance.value),
    },source)
    saving.value=true
    await api('nodes/'+props.ids[0]+'/policy',{ids:props.ids,...patch})
    emit('saved',patch.team)
  } catch(e) { error.value=errorText(e) }
  finally { saving.value=false }
}
</script>
<template>
  <form class="grid min-w-0 gap-3 border-t pt-4 text-sm" @submit.prevent="save">
    <label class="flex items-center gap-2 font-medium">
      <input v-if="!source" v-model="changeTeam" type="checkbox" :disabled="saving"/>
      {{source?'分组':'统一修改分组'}}
    </label>
    <template v-if="changeTeam">
      <Input v-model="team" list="teams" aria-label="分组名称" placeholder="输入或选择分组，留空表示未分组" :disabled="saving"/>
      <datalist id="teams"><option v-for="name in teams" :key="name" :value="name"/></datalist>
      <div v-if="teams.length" class="flex flex-wrap gap-1">
        <Button v-for="name in teams.slice(0,5)" :key="name" type="button" size="xs" :variant="team===name?'default':'secondary'" class="max-w-full" :disabled="saving" @click="team=name"><span class="truncate">{{name}}</span></Button>
      </div>
      <p v-if="!source || team.trim()!==source.team" class="text-xs text-muted-foreground">变更分组会影响按分组授权的证书托管范围。</p>
    </template>
    <label class="flex items-center gap-2 font-medium">
      <input v-if="!source" v-model="changeTags" type="checkbox" :disabled="saving"/>
      {{source?'标签':'替换全部标签'}}
    </label>
    <Input v-if="changeTags" v-model="tags" aria-label="分机标签" placeholder="逗号分隔，最多 10 个，留空清除" :disabled="saving"/>
    <div class="divide-y rounded-lg border px-3">
      <div v-for="(title,key) in switches" :key="key" class="flex flex-wrap items-center justify-between gap-1 py-2">
        <span>{{title}}通知</span>
        <SwitchRoot v-if="source" :model-value="rules[key]==='on'" :aria-label="title+'通知'" :disabled="saving"
          class="group w-9 rounded-full bg-input p-[3px] data-[state=checked]:bg-primary" @update:model-value="rules[key]=mode($event)">
          <SwitchThumb class="block size-3.5 rounded-full bg-[var(--primary-fg)] transition-transform group-data-[state=checked]:translate-x-4"/>
        </SwitchRoot>
        <Select v-else v-model="rules[key]" :disabled="saving">
          <SelectTrigger class="w-28" :aria-label="title+'通知'"><SelectValue/></SelectTrigger>
          <SelectContent>
            <SelectItem value="keep">保持原样</SelectItem>
            <SelectItem value="on">开启</SelectItem><SelectItem value="off">关闭</SelectItem>
          </SelectContent>
        </Select>
      </div>
    </div>
    <div class="flex flex-wrap items-center justify-between gap-2">
      <strong class="font-medium">定时维护</strong>
      <Select v-model="maintenance" :disabled="saving">
        <SelectTrigger class="w-44" aria-label="定时维护"><SelectValue/></SelectTrigger>
        <SelectContent>
          <SelectItem value="keep">保持原样</SelectItem>
          <SelectItem v-for="m in [15,30,60,240,1440]" :key="m" :value="String(m)">维护 {{m<60?m+' 分钟':m/60+' 小时'}}</SelectItem>
          <SelectItem value="custom">自定义时长</SelectItem>
          <SelectItem value="0">立即结束维护</SelectItem>
        </SelectContent>
      </Select>
    </div>
    <label v-if="maintenance==='custom'" class="flex items-center justify-between gap-2">
      时长（分钟）
      <Input v-model="minutes" class="w-44" type="number" required min="1" max="10080" step="1" placeholder="1 至 10080" :disabled="saving"/>
    </label>
    <p class="text-xs leading-5 text-muted-foreground">全局规则也需开启。关闭通知会取消对应待发消息。维护从保存时起算，暂停登录及上下线通知并取消待发消息，记录照常保留，到期恢复原规则，不补发。</p>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{error}}</p>
    <div class="flex justify-end gap-2">
      <Button type="button" variant="outline" :disabled="saving" @click="emit('cancel')">取消</Button>
      <Button type="submit" :disabled="saving"><LoaderCircle v-if="saving" class="animate-spin"/>{{source?'保存设置':'应用到 '+ids.length+' 台'}}</Button>
    </div>
  </form>
</template>
