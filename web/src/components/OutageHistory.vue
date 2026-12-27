<script setup lang="ts">
import { ref } from 'vue'
import { api, clock, errorText } from '@/lib/api'
import { Button } from '@/components/ui/button'

interface History { now:number; outages:{ offline_at:number; recovered:number|null }[] }
const props = defineProps<{ id:number }>()
const history = ref<History>()
const busy = ref(false)
const error = ref('')
async function load(){
  if (busy.value) return
  busy.value=true
  error.value=''
  try { history.value=await api<History>('nodes/'+props.id+'/policy') }
  catch(e) { error.value=errorText(e) }
  finally { busy.value=false }
}
function duration(seconds:number) {
  return (seconds>=3600?Math.floor(seconds/3600)+' 小时 ':'')+Math.floor(seconds/60)%60+' 分 '+seconds%60+' 秒'
}
</script>
<template>
  <details class="rounded-lg border px-3 py-2 text-sm" @toggle="($event.target as HTMLDetailsElement).open && load()">
    <summary class="cursor-pointer font-medium">离线历史 · 最近 20 次</summary>
    <div class="my-2 flex items-center justify-between gap-2 text-xs text-muted-foreground">
      超过 180 秒无心跳起算 · 北京时间
      <Button variant="outline" size="xs" :disabled="busy" @click="load">{{busy?'读取中…':'刷新'}}</Button>
    </div>
    <p v-if="error" role="alert" class="text-destructive">{{error}}</p>
    <template v-else-if="history">
      <p v-if="!history.outages.length" class="text-xs text-muted-foreground">保留期内暂无离线记录。</p>
      <ol class="max-h-48 divide-y overflow-y-auto text-xs tabular-nums">
        <li v-for="row in history.outages" :key="row.offline_at" class="grid gap-1 py-2">
          <span>{{clock(row.offline_at)}} → {{row.recovered?clock(row.recovered):'仍离线'}}</span>
          <span class="text-muted-foreground">持续 {{duration((row.recovered??history.now)-row.offline_at)}}</span>
        </li>
      </ol>
    </template>
  </details>
</template>
