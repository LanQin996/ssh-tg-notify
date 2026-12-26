<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import { useElementSize } from '@vueuse/core'

const props = defineProps<{ trend: number[]; now: number; daily:boolean }>()
const root = ref<HTMLElement>()
const { width } = useElementSize(root, { width: 480, height: 210 })
const fillId = useId()
const selected = ref<number | null>(null)
const top = 11
const baseline = 181
const last = computed(() => props.trend.length - 1)
const format = new Intl.NumberFormat('zh-CN')

const scale = computed(() => {
  const peak = Math.max(0, ...props.trend)
  const raw = Math.max(1, peak / 4)
  const unit = 10 ** Math.floor(Math.log10(raw))
  const step = Math.ceil(raw / unit) * unit
  const count = Math.max(4, Math.ceil(peak / step))
  const max = count * step
  const left = Math.min(width.value / 3, format.format(max).length * 7 + 13)
  const span = Math.max(0, width.value - left - 10)
  const y = (value: number) => baseline - value / max * (baseline - top)
  const ticks = Array.from({ length: count + 1 }, (_, i) => ({ y: y(i * step), label: format.format(i * step) }))
  return { left, span, y, ticks }
})

const points = computed(() => {
  const { left, span, y } = scale.value
  const hour = Math.floor(props.now / 3600) + 8
  return props.trend.map((count, i) => {
    const date = new Date((hour + (i-last.value)*(props.daily?24:1)) * 3600000)
    if (props.daily) return {
      x:left+span*i/last.value, y:y(count), count,
      label:`${date.getUTCMonth()+1}/${date.getUTCDate()}`,
      time:`${date.getUTCMonth()+1}月${date.getUTCDate()}日`,
    }
    const label = String(date.getUTCHours()).padStart(2, '0') + ':00'
    const time = `${date.getUTCMonth() + 1}月${date.getUTCDate()}日 ${label}`
    return { x: left + span * (last.value ? i / last.value : 1), y: y(count), label, time, count }
  })
})

const labels = computed(() => {
  const intervals = Math.min(5, last.value, Math.floor(scale.value.span / 60))
  if (intervals < 1) return points.value.slice(-1)
  return Array.from({ length: intervals + 1 }, (_, i) => points.value[Math.round(i * last.value / intervals)])
})

// Equal hourly spacing: harmonic tangents preserve monotonicity, including flat zero runs.
const paths = computed(() => {
  const list = points.value
  if (list.length < 2) return { line: '', area: '' }
  const slope = list.map(({ y }, i) => {
    if (i === 0) return list[1].y - y
    if (i === last.value) return y - list[i - 1].y
    const a = y - list[i - 1].y
    const b = list[i + 1].y - y
    return a * b <= 0 ? 0 : 2 * a * b / (a + b)
  })
  let line = `M${list[0].x} ${list[0].y}`
  for (let i = 1; i < list.length; i++) {
    const a = list[i - 1], b = list[i]
    const dx = (b.x - a.x) / 3
    line += ` C${a.x + dx} ${a.y + slope[i - 1] / 3} ${b.x - dx} ${b.y - slope[i] / 3} ${b.x} ${b.y}`
  }
  return { line, area: `${line} V${baseline} H${list[0].x} Z` }
})

const end = computed(() => points.value[last.value])
const active = computed(() => selected.value === null ? undefined : points.value[selected.value])
const tipStyle = computed(() => {
  const p = active.value
  if (!p) return {}
  const left = Math.max(0, Math.min(width.value - 166, p.x - 83))
  return { left: left + 'px', top: (p.y > 95 ? p.y - 81 : p.y + 15) + 'px' }
})

function point(event: PointerEvent) {
  if (!root.value || last.value < 0) return
  const { left, span } = scale.value
  const ratio = (event.clientX - root.value.getBoundingClientRect().left - left) / Math.max(1, span)
  selected.value = Math.round(Math.max(0, Math.min(1, ratio)) * last.value)
}

function navigate(event: KeyboardEvent) {
  const index = selected.value ?? last.value
  switch (event.key) {
    case 'ArrowLeft': case 'ArrowDown': selected.value = Math.max(0, index - 1); break
    case 'ArrowRight': case 'ArrowUp': selected.value = Math.min(last.value, index + 1); break
    case 'Home': selected.value = 0; break
    case 'End': selected.value = last.value; break
    case 'Escape': selected.value = null; break
    default: return
  }
  event.preventDefault()
}
</script>

<template>
  <div ref="root" class="trend-chart">
    <div v-if="end" class="plot" role="slider" tabindex="0" :aria-label="(daily?'每日':'每小时')+' SSH 登录次数，北京时间'"
      :aria-valuemin="0" :aria-valuemax="last" :aria-valuenow="selected ?? last"
      :aria-valuetext="(active ?? end).time + '，登录 ' + (active ?? end).count + ' 次'"
      @focus="selected ??= last" @blur="selected = null" @keydown="navigate"
      @pointermove="point" @pointerdown="point" @pointercancel="selected = null"
      @pointerleave="$event.pointerType === 'mouse' && (selected = null)">
      <svg width="100%" height="210" aria-hidden="true">
        <defs>
          <linearGradient :id="fillId" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stop-color="currentColor" stop-opacity=".16" />
            <stop offset="1" stop-color="currentColor" stop-opacity=".018" />
          </linearGradient>
        </defs>
        <g v-for="tick in scale.ticks" :key="tick.label">
          <line :x1="scale.left" :x2="end.x" :y1="tick.y" :y2="tick.y" class="gridline" />
          <text :x="scale.left - 9" :y="tick.y + 4" text-anchor="end">{{ tick.label }}</text>
        </g>
        <text v-for="p in labels" :key="p.time" :x="p.x" y="205"
          :text-anchor="p === end ? 'end' : p === points[0] ? 'start' : 'middle'">{{ p.label }}</text>
        <path :d="paths.area" :fill="'url(#' + fillId + ')'" />
        <path :d="paths.line" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" />
        <line v-if="active" :x1="active.x" :x2="active.x" :y1="top" :y2="baseline"
          stroke="currentColor" stroke-opacity=".55" stroke-dasharray="3 3" />
        <circle :cx="end.x" :cy="end.y" r="8" fill="currentColor" opacity=".14" />
        <circle :cx="end.x" :cy="end.y" r="4.5" class="dot" />
        <circle v-if="active && active !== end" :cx="active.x" :cy="active.y" r="5" class="dot" />
      </svg>
      <div v-if="active" class="tip" :style="tipStyle" aria-hidden="true">
        <span>{{ active.time }} · 北京时间</span>
        <div>登录次数 <strong>{{ format.format(active.count) }}</strong></div>
      </div>
    </div>
    <div v-else class="empty">暂无登录数据</div>
  </div>
</template>

<style scoped>
.trend-chart { width: 100%; min-width: 0; height: 210px; font-variant-numeric: tabular-nums; }
.plot { position: relative; height: 100%; color: var(--primary); cursor: crosshair; touch-action: pan-y; user-select: none; }
.plot:focus-visible { outline: 2px solid var(--ring); outline-offset: 2px; border-radius: 6px; }
svg { display: block; overflow: hidden; }
text, .empty { fill: var(--muted-foreground); color: var(--muted-foreground); font-size: 11px; }
.empty { display: grid; place-items: center; height: 100%; font-size: 13px; }
.gridline { stroke: var(--border); stroke-width: 1; stroke-dasharray: 3 4; }
.dot { fill: currentColor; stroke: var(--popover); stroke-width: 2; }
.tip {
  position: absolute; pointer-events: none; box-sizing: border-box; width: min(166px, 100%);
  padding: 9px 11px; color: var(--foreground); background: var(--popover);
  border: 1px solid var(--border); border-radius: 9px; font-size: 12px; line-height: 18px;
  box-shadow: 0 4px 14px #00000012, 0 1px 3px #00000008;
}
.tip span { color: var(--muted-foreground); font-size: 11px; }
.tip div { display: flex; align-items: center; gap: 6px; margin-top: 5px; }
.tip div::before { content: ''; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
.tip strong { margin-left: auto; font-size: 14px; font-weight: 600; }
</style>
