<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import type { MatrixSample } from './studies'
import { groupMatrixRuns } from './studyMatrix'
const props = defineProps<{ runs: MatrixSample[], title: string }>()
const emit = defineEmits<{ open: [run: string, attempt: string] }>()
const canvas = ref<HTMLCanvasElement>()
const palette = ['#147b78', '#90462f', '#4b65a3', '#925ba7', '#496629']
const selection = ref('')
const groups = computed(() => groupMatrixRuns(props.runs))
watch(groups, value => { if (!value.has(selection.value)) selection.value = value.keys().next().value ?? '' }, { immediate: true })
const group = computed(() => groups.value.get(selection.value))
const filtered = computed(() => group.value?.runs ?? [])
const rateLabel = computed(() => group.value?.rateBasis === 'per_device' ? 'событий/с на устройство' : 'событий/с всего')
const sizes = computed(() => [...new Set(filtered.value.map(run => run.bytes))].sort((a, b) => a - b))
const rates = computed(() => [...new Set(filtered.value.map(run => run.rate as number))].sort((a, b) => a - b))
const cells = computed(() => sizes.value.map(bytes => rates.value.map(rate => {
  const runs = filtered.value.filter(run => run.bytes === bytes && run.rate === rate)
  const latency = median(runs.map(run => run.p95))
  return { rate, latency, throughput: median(runs.map(run => run.useful_rate)), errors: median(runs.map(run => run.error_percent)),
    observations: runs.reduce((total, run) => total + (run.observation_count ?? 0), 0), repeats: runs.length,
    representative: runs.find(run => run.p95 === latency) }
})))
const maximum = computed(() => Math.max(1, ...cells.value.flatMap(row => row.map(cell => cell.latency ?? 0))))
const resize = new ResizeObserver(draw)
watch(canvas, (value, previous) => {
  if (previous) resize.unobserve(previous)
  if (value) resize.observe(value)
})
watch([cells, canvas], () => { void nextTick(draw) })
onBeforeUnmount(() => resize.disconnect())

function median(values: (number | null)[]) {
  const sorted = values.filter((value): value is number => value !== null).sort((a, b) => a - b)
  return sorted[Math.floor((sorted.length - 1) / 2)] ?? null
}

function draw() {
  const element = canvas.value
  if (!element || rates.value.length < 2) return
  const context = element.getContext('2d')
  if (!context) return
  const width = Math.max(240, element.clientWidth), height = 184, ratio = window.devicePixelRatio || 1
  element.width = width * ratio
  element.height = height * ratio
  context.scale(ratio, ratio)
  const firstRate = rates.value[0], lastRate = rates.value.at(-1)!
  const top = 14, left = 64, bottom = height - 31, right = width - 18
  const peak = Math.max(1, ...cells.value.flatMap(row => row.map(cell => cell.throughput ?? 0)))
  context.strokeStyle = '#64748b'
  context.fillStyle = getComputedStyle(element).color
  context.font = '12px system-ui'
  context.beginPath()
  context.moveTo(left, top)
  context.lineTo(left, bottom)
  context.lineTo(right, bottom)
  context.stroke()
  context.fillText(peak.toFixed(1), 3, top + 8, 58)
  context.fillText('0', 3, bottom)
  context.fillText(String(firstRate), left, bottom + 19)
  context.fillText(String(lastRate), right - context.measureText(String(lastRate)).width, bottom + 19)
  cells.value.forEach((row, index) => {
    context.strokeStyle = palette[index % palette.length]
    context.fillStyle = context.strokeStyle
    let active = false
    context.beginPath()
    for (const cell of row) {
      if (cell.throughput === null) { active = false; continue }
      const x = left + (cell.rate - firstRate) / (lastRate - firstRate) * (right - left)
      const y = bottom - cell.throughput / peak * (bottom - top)
      if (active) context.lineTo(x, y)
      else context.moveTo(x, y)
      context.fillRect(x - 2, y - 2, 4, 4)
      active = true
    }
    context.stroke()
  })
}

function open(run: MatrixSample | undefined) {
  if (run) emit('open', run.run, run.attempt)
}
</script>

<template>
  <section v-if="groups.size" class="series" :aria-label="title + ': матрица нагрузки'">
    <h5>{{ title }} · матрица нагрузки</h5>
    <label v-if="groups.size > 1">Условия матрицы <select v-model="selection">
      <option v-for="[key, item] in groups" :key="key" :value="key">{{ item.label }}</option>
    </select></label>
    <p v-else>{{ group?.label }}</p>
    <div class="matrix-scroll" tabindex="0" aria-label="Тепловая карта задержки">
      <table class="report">
        <caption>Медиана p95 RTT по повторам, нс</caption>
        <thead><tr><th>Байт / {{ rateLabel }}</th><th v-for="rate in rates" :key="rate">{{ rate }}</th></tr></thead>
        <tbody><tr v-for="(row, index) in cells" :key="sizes[index]">
          <th scope="row">{{ sizes[index] }}</th>
          <td v-for="cell in row" :key="cell.rate" :style="{ backgroundColor: cell.latency === null ? '' : `rgb(20 123 120 / ${.12 + .45 * cell.latency / maximum})` }">
            <button type="button" v-if="cell.latency !== null" @click="open(cell.representative)">{{ cell.latency }}</button>
            <span v-else>—</span>
            <small v-if="cell.repeats">{{ cell.repeats }} повт. · {{ cell.observations }} набл. · ошибки {{ cell.errors?.toFixed(2) ?? '—' }}%</small>
          </td>
        </tr></tbody>
      </table>
    </div>
    <template v-if="rates.length > 1">
      <p>Кривые насыщения · заданная скорость ({{ rateLabel }}) и суммарная полезная скорость (событий/с).</p>
      <canvas ref="canvas" role="img" :aria-label="title + ': полезная скорость по размерам сообщений'" />
      <ul class="curve-legend"><li v-for="(size, i) in sizes" :key="size"><span :style="{ backgroundColor: palette[i % palette.length] }"></span>{{ size }} байт</li></ul>
      <div class="matrix-scroll" tabindex="0" aria-label="Таблица полезной скорости">
        <table class="report">
          <caption>Полезная скорость, медиана по повторам</caption>
          <thead><tr><th>Байт / {{ rateLabel }}</th><th v-for="rate in rates" :key="rate">{{ rate }}</th></tr></thead>
          <tbody><tr v-for="(row, index) in cells" :key="sizes[index]">
            <th scope="row">{{ sizes[index] }}</th><td v-for="cell in row" :key="cell.rate">{{ cell.throughput?.toFixed(2) ?? '—' }}</td>
          </tr></tbody>
        </table>
      </div>
    </template>
  </section>
</template>

<style scoped>
canvas { width: 100%; height: 184px; }
small { display: block; }
.matrix-scroll { max-width: 100%; overflow-x: auto; }
.curve-legend { display: flex; flex-wrap: wrap; gap: .75rem; list-style: none; padding: 0; }
.curve-legend span { display: inline-block; width: .75em; height: .75em; margin-right: .25em; }
</style>
