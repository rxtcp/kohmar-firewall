<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { count } from '../format'

const props = defineProps<{ samples: { seconds: number, acknowledged: number, dropped: number }[] }>()
const cursor = ref<number>()
const canvas = ref<SVGSVGElement>()
const left = 65, right = 625, top = 14, bottom = 181
const start = computed(() => Math.floor(props.samples[0]?.seconds ?? 0))
const duration = computed(() => Math.max(1, Math.ceil((props.samples.at(-1)?.seconds ?? 0) - start.value)))
const maximum = computed(() => {
  const max = props.samples.at(-1)?.acknowledged ?? 0
  const unit = 10 ** Math.floor(Math.log10(Math.max(1, max / 4)))
  return 4 * Math.max(1, Math.ceil(max / (4 * unit))) * unit
})
const x = (seconds: number) => left + (seconds - start.value) / duration.value * (right - left)
const y = (value: number) => bottom - value / maximum.value * (bottom - top)
const points = computed(() => props.samples.map(sample => `${x(sample.seconds)},${y(sample.acknowledged)}`).join(' '))
const current = computed(() => props.samples[cursor.value ?? props.samples.length - 1])
const seconds = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 1 })
const tooltip = computed(() => {
  if (!current.value) return undefined
  const sample = current.value
  return { x: Math.max(left, Math.min(right - 124, x(sample.seconds) - 62)),
    y: Math.max(top, y(sample.acknowledged) - 30),
    label: seconds.format(sample.seconds) + ' с · ' + count(sample.acknowledged) }
})
watch(() => props.samples[0], () => { cursor.value = undefined })

function hover(event: PointerEvent) {
  const bounds = canvas.value?.getBoundingClientRect()
  if (!bounds?.width) return
  const coordinate = (event.clientX - bounds.left) / bounds.width * 640
  const target = start.value + (coordinate - left) / (right - left) * duration.value
  cursor.value = props.samples.reduce((nearest, sample, index) =>
    Math.abs(sample.seconds - target) < Math.abs(props.samples[nearest].seconds - target) ? index : nearest, 0)
}
</script>

<template>
  <div class="live-chart">
    <p v-if="!current" role="status">Ожидаем снимок счётчиков от агентов.</p>
    <template v-else>
      <svg ref="canvas" viewBox="0 0 640 213" role="img" aria-label="Подтверждения по времени"
        @pointermove="hover" @pointerleave="cursor = undefined">
        <g v-for="tick in 5" :key="tick">
          <line :x1="left" :x2="right" :y1="y((tick - 1) * maximum / 4)" :y2="y((tick - 1) * maximum / 4)" />
          <text :x="left - 8" :y="y((tick - 1) * maximum / 4)" text-anchor="end" dominant-baseline="middle">
            {{ count((tick - 1) * maximum / 4) }}
          </text>
          <text :x="x(start + (tick - 1) * duration / 4)" :y="bottom + 20" text-anchor="middle">
            {{ seconds.format(start + (tick - 1) * duration / 4) }} с
          </text>
        </g>
        <polyline :points="points" />
        <line class="cursor" :x1="x(current.seconds)" :x2="x(current.seconds)" :y1="top" :y2="bottom" />
        <circle :cx="x(current.seconds)" :cy="y(current.acknowledged)" r="4" />
        <g v-if="tooltip && cursor != null" aria-hidden="true" class="chart-tip">
          <rect :x="tooltip.x" :y="tooltip.y" width="124" height="22" rx="5" />
          <text :x="tooltip.x + 62" :y="tooltip.y + 15" text-anchor="middle">{{ tooltip.label }}</text>
        </g>
      </svg>
      <div class="chart-readout">
        <label v-if="samples.length > 1">Снимок для просмотра
          <input type="range" min="0" :max="samples.length - 1" :value="cursor ?? samples.length - 1"
            :aria-valuetext="seconds.format(current.seconds) + ' с, подтверждено ' + count(current.acknowledged)"
            @input="cursor = Number(($event.target as HTMLInputElement).value)">
        </label>
        <output>{{ seconds.format(current.seconds) }} с · подтверждено <strong>{{ count(current.acknowledged) }}</strong>
          · отказы очереди <strong>{{ count(current.dropped) }}</strong></output>
      </div>
    </template>
  </div>
</template>

<style scoped>
svg { display: block; width: 100%; height: auto; min-height: 105px }
text { fill: var(--muted); font-size: 14px; font-variant-numeric: tabular-nums }
line { stroke: var(--border) }
polyline, .cursor { fill: none; stroke: var(--study-accent); stroke-width: 2; vector-effect: non-scaling-stroke }
.cursor { stroke-width: 1; stroke-dasharray: 4 4 }
circle { fill: var(--study-accent) }
.chart-tip { pointer-events: none }
.chart-tip rect { fill: white; stroke: #c7cfee }
.chart-tip text { fill: var(--ink); font-weight: 650 }
.chart-readout { display: grid; gap: .5rem }
.chart-readout label { display: flex; align-items: center; flex-wrap: wrap; gap: .5rem 1rem }
.chart-readout input { width: min(15rem, 100%); min-height: 24px; accent-color: var(--study-accent) }
output { justify-self: start; color: var(--ink); background: #edf0ff; border-radius: 6px; padding: .4rem .55rem; font-size: .88rem }
</style>
