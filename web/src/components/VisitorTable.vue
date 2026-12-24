<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Ban, Check, ChevronLeft, ChevronRight, CircleAlert, Ellipsis, LoaderCircle, RotateCcw, Search, ShieldCheck, Users, VolumeX } from '@lucide/vue'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { api, clock, errorText, type Moderation, type Visitors, type VisitorState } from '@/lib/api'

const props = defineProps<{ revision: number; now: number }>()
const labels = { normal: '正常', muted: '禁言中', blocked: '已拉黑' }
const durations = [
  { action: 'mute_1h', text: '禁言 1 小时' },
  { action: 'mute_24h', text: '禁言 24 小时' },
  { action: 'mute_7d', text: '禁言 7 天' },
] as const
const limit = 10
const records = ref<Visitors>({ total: 0, items: [] })
const page = ref(1)
const pages = computed(() => Math.max(1, Math.ceil(records.value.total / limit)))
const query = ref('')
const applied = ref('')
const status = ref<VisitorState | 'all'>('all')
const busy = ref(false)
const working = ref(false)
const error = ref('')
const validation = ref('')
const result = ref('')
const dialogOpen = ref(false)
const blockId = ref('')
const manual = ref(false)
const dialogError = ref('')
let sequence = 0

function validId(value: string) {
  return /^[1-9]\d*$/.test(value) && Number.isSafeInteger(Number(value)) && Number(value) < 2 ** 52
}
function apply() {
  validation.value = ''
  const uid = query.value.trim()
  if (uid && !validId(uid)) { validation.value = '请输入正整数 Telegram UID。'; return }
  applied.value = uid
  page.value = 1
  result.value = ''
  void load()
}
function reset() {
  query.value = ''
  status.value = 'all'
  apply()
}
async function load() {
  const id = ++sequence
  const params = new URLSearchParams({ page: String(page.value), limit: String(limit), status: status.value })
  if (applied.value) params.set('q', applied.value)
  busy.value = true
  try {
    const data = await api<Visitors>('visitors?' + params)
    if (id !== sequence) return
    records.value = data
    error.value = ''
    if (page.value > pages.value) { page.value = pages.value; void load() }
  } catch (e) { if (id === sequence) error.value = errorText(e) }
  finally { if (id === sequence) busy.value = false }
}
watch(() => props.revision, load, { immediate: true })
function move(by: number) { page.value += by; void load() }
function block(uid?: number) {
  manual.value = uid === undefined
  blockId.value = uid === undefined ? '' : String(uid)
  dialogError.value = ''
  dialogOpen.value = true
}
function manualBlock() { block() }
defineExpose({ manualBlock })
async function moderate(id: string, action: Moderation) {
  if (working.value) return
  if (!validId(id)) { dialogError.value = '请输入正整数 Telegram UID。'; return }
  working.value = true
  dialogError.value = error.value = result.value = ''
  try {
    const response = await api<{ ok: boolean }>('visitors/' + id + '/moderate', { action })
    if (!response.ok) throw new Error('操作失败，请重试。')
    dialogOpen.value = false
    const message = action === 'block' ? '已拉黑' : action === 'clear' ? '已解除限制' : '已' + durations.find(d => d.action === action)!.text
    result.value = '访客 ' + id + ' ' + message
    await load()
  } catch (e) {
    if (action === 'block') dialogError.value = errorText(e)
    else error.value = errorText(e)
  } finally { working.value = false }
}
</script>

<template>
  <Card class="surface visitors min-w-0 gap-0 overflow-hidden py-0">
    <form class="visitor-filters" @submit.prevent="apply">
      <div class="relative min-w-0"><Search class="form-icon"/><Input v-model="query" class="pl-10" inputmode="numeric" aria-label="访客 UID" placeholder="输入完整 Telegram UID" @input="validation=''"/></div>
      <Select v-model="status" @update:model-value="apply">
        <SelectTrigger aria-label="访客状态" class="w-full"><SelectValue/></SelectTrigger>
        <SelectContent><SelectItem value="all">全部状态</SelectItem><SelectItem v-for="(text,key) in labels" :key="key" :value="key">{{ text }}</SelectItem></SelectContent>
      </Select>
      <div class="flex gap-2">
        <Button type="submit" :disabled="busy" class="flex-1"><Search/>查询</Button>
        <Button type="button" variant="outline" size="icon" aria-label="重置筛选" title="重置筛选" @click="reset"><RotateCcw/></Button>
      </div>
      <span class="hidden justify-self-end text-xs text-muted-foreground lg:block">时间均为北京时间</span>
    </form>
    <p v-if="validation || error" role="alert" class="flex items-center gap-2 px-5 pb-4 text-sm text-destructive">
      <CircleAlert class="size-4"/>{{ validation || error }}<Button v-if="error && !validation" variant="outline" size="sm" @click="load">重试</Button>
    </p>
    <p v-else-if="result" role="status" class="flex items-center gap-2 px-5 pb-4 text-sm text-primary"><Check class="size-4"/>{{ result }}</p>
    <Table :aria-busy="busy">
      <TableHeader><TableRow>
        <TableHead>访客 UID</TableHead><TableHead class="hidden lg:table-cell">最近活动</TableHead>
        <TableHead class="hidden sm:table-cell">近 30 天转发</TableHead><TableHead class="hidden md:table-cell">验证有效期</TableHead>
        <TableHead>私聊状态</TableHead><TableHead class="text-right">操作</TableHead>
      </TableRow></TableHeader>
      <TableBody>
        <TableRow v-for="item in records.items" :key="item.id">
          <TableCell>
            <span class="font-mono text-[13px] font-medium">{{ item.id }}</span>
            <small class="mobile-note block lg:hidden">{{ item.last_seen ? '活动于 ' + clock(item.last_seen).slice(5,16) : '暂无活动' }}</small>
            <small class="mobile-note block sm:hidden">近 30 天转发 {{ item.received }} 条</small>
          </TableCell>
          <TableCell class="hidden text-muted-foreground tabular-nums lg:table-cell">{{ item.last_seen ? clock(item.last_seen) : '暂无活动' }}</TableCell>
          <TableCell class="hidden tabular-nums sm:table-cell">{{ item.received.toLocaleString() }} 条</TableCell>
          <TableCell class="hidden tabular-nums md:table-cell">
            <span v-if="item.verified_until && item.verified_until > now" class="flex items-center gap-1.5 text-primary"><ShieldCheck class="size-3.5"/>{{ clock(item.verified_until).slice(5,16) }}</span>
            <span v-else class="text-muted-foreground">{{ item.verified_until ? '已过期' : '暂无验证' }}</span>
          </TableCell>
          <TableCell>
            <Badge variant="secondary" class="state-pill" :class="{ online:item.status==='normal', pending:item.status==='muted', offline:item.status==='blocked' }"><i/>{{ labels[item.status] }}</Badge>
            <small v-if="item.status==='muted' && item.muted_until" class="mobile-note mt-1 block">至 {{ clock(item.muted_until).slice(5,16) }}</small>
            <small class="mobile-note block md:hidden">{{ item.verified_until && item.verified_until > now ? '验证至 ' + clock(item.verified_until).slice(5,16) : item.verified_until ? '验证已过期' : '暂无验证' }}</small>
          </TableCell>
          <TableCell class="text-right">
            <DropdownMenu>
              <DropdownMenuTrigger as-child><Button variant="ghost" size="icon-sm" :aria-label="'访客 ' + item.id + ' 的操作'" :disabled="working"><Ellipsis/></Button></DropdownMenuTrigger>
              <DropdownMenuContent align="end" class="w-40">
                <DropdownMenuItem v-if="item.status!=='normal'" @select="moderate(String(item.id),'clear')"><Check/>{{ item.status==='blocked' ? '解除拉黑' : '解除禁言' }}</DropdownMenuItem>
                <template v-if="item.status!=='blocked'">
                  <DropdownMenuItem v-for="duration in durations" :key="duration.action" @select="moderate(String(item.id),duration.action)"><VolumeX/>{{ duration.text }}</DropdownMenuItem>
                  <DropdownMenuSeparator/>
                  <DropdownMenuItem variant="destructive" @select="block(item.id)"><Ban/>永久拉黑</DropdownMenuItem>
                </template>
              </DropdownMenuContent>
            </DropdownMenu>
          </TableCell>
        </TableRow>
      </TableBody>
    </Table>
    <div v-if="!records.items.length && !error" class="empty-state"><Users/>{{ busy ? '正在查询…' : '暂无符合条件的访客' }}</div>
    <div class="page-controls">
      <span>共 {{ records.total }} 位访客</span>
      <div class="flex items-center gap-3">
        <Button aria-label="上一页" size="icon-sm" variant="outline" :disabled="page<=1||busy" @click="move(-1)"><ChevronLeft/></Button>
        <span>{{ page }} / {{ pages }}</span>
        <Button aria-label="下一页" size="icon-sm" variant="outline" :disabled="page>=pages||busy" @click="move(1)"><ChevronRight/></Button>
      </div>
    </div>
  </Card>
  <Dialog :open="dialogOpen" @update:open="!working && (dialogOpen=$event)">
    <DialogContent class="max-h-[90dvh] overflow-y-auto sm:max-w-[420px]">
      <DialogHeader class="text-left">
        <DialogTitle class="flex items-center gap-2"><Ban class="size-5 text-destructive"/>永久拉黑访客</DialogTitle>
        <DialogDescription class="leading-relaxed">该访客将无法继续私聊，直到管理员手动解除拉黑。</DialogDescription>
      </DialogHeader>
      <form @submit.prevent="moderate(blockId.trim(),'block')">
        <template v-if="manual">
          <Label for="block-uid" class="mb-2">Telegram UID</Label>
          <Input id="block-uid" v-model="blockId" required inputmode="numeric" placeholder="请输入要拉黑的访客 UID" :disabled="working" @input="dialogError=''"/>
        </template>
        <p v-else class="rounded-md bg-muted p-3 font-mono text-sm">UID {{ blockId }}</p>
        <p v-if="dialogError" class="mt-3 text-sm text-destructive" role="alert">{{ dialogError }}</p>
        <DialogFooter class="mt-6 flex-row justify-end gap-2">
          <Button type="button" variant="outline" :disabled="working" @click="dialogOpen=false">取消</Button>
          <Button type="submit" variant="destructive" :disabled="working || !blockId.trim()"><LoaderCircle v-if="working" class="animate-spin"/>确认拉黑</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  </Dialog>
</template>

<style scoped>
.visitor-filters { display:grid; grid-template-columns:minmax(180px,300px) 130px auto 1fr; align-items:center; gap:12px; padding:20px; }
.mobile-note { color:var(--muted-foreground); font-size:11px; line-height:1.6; }
@media(max-width:1023px){ .visitor-filters {grid-template-columns:minmax(0,1fr) 120px auto;} }
@media(max-width:767px){
  .visitor-filters { grid-template-columns:1fr 1fr; padding:15px; gap:10px; }
  .visitor-filters>div:first-child {grid-column:1/-1;}
  .visitors :deep(tr > :last-child) {width:56px;}
}
@media(max-width:639px){ .visitors :deep(tr > :first-child){ width:48%; } }
</style>
