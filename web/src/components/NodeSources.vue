<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Button } from '@/components/ui/button'

const props = defineProps<{ kind: 'ssh' | 'cert'; skipHardening?: boolean }>()
const cache = ref('正在检查主控缓存…')
const both = ref(false)
const mode = ref('auto')
const mirror = ref('')
const feedback = ref('')
const output = ref<HTMLTextAreaElement>()
const origin = location.origin
const key = 'lanqin:node-source:v1'
const valid = (s: string) => {
  if (!/^https:\/\/[A-Za-z0-9.:_-]+(?:\/[A-Za-z0-9_~.-]+)*\/?$/.test(s) || s.length > 500 || s.split('/').some(p => p === '..' || p === '.')) return false
  try { const u = new URL(s); return !!u.hostname && u.hostname !== 'github.com' && u.port !== '0' } catch { return false }
}
const command = computed(() => {
  const cdn = mirror.value.trim()
  if (!valid(origin) || (cdn && !valid(cdn)) || (mode.value === 'cdn1' && !cdn)) return ''
  const args = ['sudo lanqin-node install', both.value ? 'all' : props.kind, '--hub', origin]
  if (cdn) args.push('--mirror', cdn)
  args.push('--source', mode.value)
  if (props.skipHardening) args.push('--no-hardening')
  return args.join(' ')
})
async function inspect() {
  cache.value = '正在检查主控缓存…'
  try {
    const r = await fetch('/api/v1/node-files/lanqin-node-version.txt', {
      cache: 'no-store', redirect: 'error', credentials: 'omit', signal: AbortSignal.timeout(5000),
    })
    const v = r.ok ? (await r.text()).trim() : ''
    cache.value = /^\d+\.\d+\.\d+$/.test(v) ? '主控缓存 v' + v + ' · 分机将独立验签' : '缓存未就绪，请检查包、签名与版本文件'
  } catch { cache.value = '主控缓存不可达，请检查反向代理' }
}
onMounted(() => {
  try {
    const saved = JSON.parse(localStorage.getItem(key) || '{}')
    if (typeof saved.mirror === 'string' && valid(saved.mirror)) mirror.value = saved.mirror
    if (['auto','priority','hub','github','cdn1'].includes(saved.mode)) mode.value = saved.mode
  } catch { /* Preferences are optional. */ }
  void inspect()
})
async function copy() {
  if (!command.value) return
  try { localStorage.setItem(key, JSON.stringify({ mode: mode.value, mirror: mirror.value })) } catch { /* Private browser */ }
  try { await navigator.clipboard.writeText(command.value); feedback.value = '命令已复制，不包含配对码' }
  catch { output.value?.select(); feedback.value = '请手动复制已选中的命令' }
}
</script>
<template>
  <section class="grid min-w-0 gap-3 rounded-xl border p-4 text-sm" @input="feedback=''">
    <div class="flex flex-wrap items-center justify-between gap-1"><strong>分机下载源</strong><Button type="button" variant="ghost" size="sm" @click="inspect">刷新缓存状态</Button></div>
    <p class="text-xs text-muted-foreground" role="status">{{cache}}</p>
    <label class="grid gap-1">选择来源
      <select v-model="mode" class="rounded-md border bg-background p-2">
        <option value="auto">自动测速 · 优先新版</option><option value="priority">同版本优先主控，其次镜像、GitHub</option>
        <option value="hub">仅本主控缓存</option><option value="cdn1">仅自定义镜像</option><option value="github">仅 GitHub 官方</option>
      </select>
    </label>
    <label class="grid gap-1">自建 CDN 或镜像目录（可选）<input v-model.trim="mirror" type="url" maxlength="500" class="w-full rounded-md border bg-background p-2" placeholder="https://cdn.example.com/lanqin"></label>
    <label><input v-model="both" type="checkbox"> 同时安装 SSH 监控与证书组件</label>
    <p class="text-xs leading-relaxed text-muted-foreground">需在本机预置可信新版 lanqin-node 和独立发行公钥。复制时将来源偏好保存在此浏览器。实际测速、验签和授权都在分机执行，配对码在终端单独输入。</p>
    <template v-if="command"><textarea ref="output" class="w-full resize-none rounded-md border bg-muted p-2 font-mono text-xs" :value="command" aria-label="在线安装命令" readonly rows="4" @focus="output?.select()"/><Button type="button" @click="copy">复制验签安装命令</Button></template>
    <p v-else class="text-xs text-destructive">请使用 HTTPS 域名访问面板，镜像目录不能含凭据、查询参数或特殊字符。</p>
    <span v-if="feedback" role="status">{{feedback}}</span>
  </section>
</template>
