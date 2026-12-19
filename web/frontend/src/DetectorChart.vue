<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { Sample } from './device'
import Icon from './Icon.vue'

const props = defineProps<{ samples: Sample[]; capture?: boolean }>()
const filter = ref('')
const zoom = ref(1)
const position = ref(100)
const cursor = ref<number>()
const inspecting = ref(false)
const points = computed(() => props.samples
  .filter(p => (!filter.value || p.detector === filter.value) && /^\d+$/.test(p.timestamp_ns))
  .map(p => ({ ...p, ms: Number(BigInt(p.timestamp_ns) / 1000000n) }))
  .sort((a, b) => a.ms - b.ms))
const interval = computed(() => {
  const start = points.value[0]?.ms ?? 0
  const duration = (points.value.at(-1)?.ms ?? start) - start
  const width = duration / zoom.value
  return { left: start + (duration - width) * position.value / 100, width }
})
const range = computed(() => {
  const values = points.value.flatMap(p => [p.score, p.threshold])
  const low = Math.floor(Math.min(0, ...values) / 10) * 10
  const step = Math.ceil((Math.max(1, ...values) - low) / 20) * 5
  return { step, low, high: low + step * 4 }
})
function y(value: number) {
  return 100 * (range.value.high - value) / (range.value.step * 4)
}
const visible = computed(() => {
  const { left, width } = interval.value
  return points.value.filter(p => p.ms >= left && p.ms <= left + width)
    .map(p => ({ ...p, x: width ? (p.ms - left) / width * 100 : 50, y: y(p.score) }))
})
const series = computed(() => ['pst', 'som'].map(name => {
  const rows = visible.value.filter(p => p.detector === name)
  const path = rows.map(p => p.x + ',' + p.y).join(' ')
  const area = rows.length ? rows[0].x + ',100 ' + path + ' ' + rows.at(-1)!.x + ',100' : ''
  const threshold = rows.map((p, i) => (i ? 'H' + p.x + 'V' : 'M' + (rows.length === 1 ? 0 : p.x) + ' ') + y(p.threshold)).join(' ')
  return { name, rows, path, area, threshold: threshold + (rows.length === 1 ? 'H100' : '') }
}).filter(line => line.rows.length))
const clock = new Intl.DateTimeFormat('ru-RU', { timeStyle: 'medium' })
const ticks = computed(() => (interval.value.width ? [0, 25, 50, 75, 100] : [50]).map(x => {
  const ms = interval.value.left + interval.value.width * x / 100
  const text = clock.format(ms)
  return interval.value.width < 4000 ? text + '.' + String(Math.floor(ms % 1000)).padStart(3, '0') : text
}))
const index = computed(() => Math.min(cursor.value ?? Infinity, visible.value.length - 1))
const active = computed(() => visible.value[index.value])
const description = computed(() => {
  const p = active.value
  if (!p) return ''
  return p.detector.toUpperCase() + ' · ' + p.score + ' · порог ' + p.threshold + (p.alert ? ' · тревога' : '') +
    ' · ' + clock.format(p.ms)
})
watch(filter, () => { zoom.value = 1; cursor.value = undefined })

function inspect(event: PointerEvent) {
  const rect = (event.currentTarget as HTMLElement).getBoundingClientRect()
  let nearest = Infinity
  visible.value.forEach((point, i) => {
    const distance = Math.hypot(event.clientX - rect.left - point.x * rect.width / 100,
      (event.clientY - rect.top - point.y * rect.height / 100) / 3)
    if (distance < nearest) {
      nearest = distance
      cursor.value = i
    }
  })
  inspecting.value = true
}
function move(event: KeyboardEvent) {
  const positions: Record<string, number> = {
    Home: 0, End: visible.value.length - 1, ArrowLeft: index.value - 1, ArrowRight: index.value + 1,
    ArrowDown: index.value - 1, ArrowUp: index.value + 1,
  }
  if (!Object.hasOwn(positions, event.key)) return
  event.preventDefault()
  cursor.value = Math.max(0, Math.min(positions[event.key], visible.value.length - 1))
  inspecting.value = true
}
</script>

<template>
  <section class="panel activity">
    <div class="panel-title">
      <h2>Активность детекторов</h2>
      <div v-if="samples.length" class="segments" role="group" aria-label="График детекторов">
        <button v-for="name in ['', 'pst', 'som']" :key="name" :aria-pressed="filter === name"
                @click="filter = name">{{ name.toUpperCase() || 'Все' }}</button>
      </div>
    </div>
    <div v-if="!samples.length" class="empty diagram">
      <div aria-hidden="true"><Icon name="device" :size="30" /><i></i><Icon name="pulse" :size="48" /><i></i><Icon name="shield" :size="30" /></div>
      <b>{{ capture === false ? 'Захват остановлен' : capture ? 'Ожидаем оценки' : 'Ожидаем данные устройства' }}</b>
      <p>{{ capture ? 'Здесь появятся оценки PST и SOM и их пороги.' : 'Проверьте запуск службы adsd и её связь с сервером.' }}</p>
    </div>
    <template v-else>
      <div v-if="visible.length" class="plot" role="slider" aria-label="Оценка детектора" tabindex="0"
           aria-valuemin="1" :aria-valuemax="visible.length" :aria-valuenow="index + 1" :aria-valuetext="description"
           @keydown="move" @pointermove="inspect" @pointerdown="inspect" @pointerleave="inspecting = false"
           @focus="inspecting = true" @blur="inspecting = false">
        <div v-for="i in 5" :key="i" class="gridline" :style="{ top: (i - 1) * 25 + '%' }">
          <span>{{ range.high - (i - 1) * range.step }}</span>
        </div>
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
          <g v-for="line in series" :key="line.name" :class="line.name">
            <linearGradient :id="line.name" x2="0" y2="1">
              <stop stop-color="currentColor" stop-opacity=".21" />
              <stop offset="1" stop-color="currentColor" stop-opacity=".015" />
            </linearGradient>
            <polygon :points="line.area" :fill="'url(#' + line.name + ')'" />
            <path :d="line.threshold" fill="none" stroke="currentColor" stroke-dasharray="5 5" vector-effect="non-scaling-stroke" stroke-width="1.5" />
            <polyline :points="line.path" fill="none" stroke="currentColor" stroke-linejoin="round" stroke-width="2.25" vector-effect="non-scaling-stroke" />
          </g>
        </svg>
        <i v-for="(p,i) in visible" :key="i" :class="[p.detector, { alarm: p.alert, selected: inspecting && i === index }]"
           :style="{ left: p.x + '%', top: p.y + '%' }" />
        <div class="ticks"><span v-for="(tick,i) in ticks" :key="i">{{ tick }}</span></div>
        <span v-if="inspecting && active" class="readout">{{ description }}</span>
      </div>
      <p v-else class="empty">В выбранном интервале нет оценок {{ filter.toUpperCase() }}.</p>
      <div class="legend">
        <span v-for="line in series" :key="line.name" :class="line.name">{{ line.name.toUpperCase() }}</span>
        <span class="threshold">Порог</span><span class="alarm">Тревога</span>
      </div>
      <details>
        <summary>Масштаб и интервал</summary>
        <div class="fields">
          <label>Масштаб ×{{ zoom }}<input v-model.number="zoom" type="range" min="1" max="40"></label>
          <label>Позиция<input v-model.number="position" type="range" min="0" max="100" :disabled="zoom === 1"></label>
          <button @click="zoom = 1; position = 100">Весь интервал</button>
        </div>
        <p>Показана выборка последних оценок. Наведите указатель или используйте стрелки на графике для просмотра значений.</p>
      </details>
    </template>
  </section>
</template>
