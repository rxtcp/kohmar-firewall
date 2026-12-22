<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { api } from '../api'
import { explain, label, path, type Run } from './studies'

type Observation = { artifact_id: string, row: number, value: Record<string, unknown> }
type Page = { offset: number, rows: Observation[], next: number | null, total: number, validity: string }
type Kind = 'sender' | 'receiver' | 'resources'
type Metric = { id: string, name: string, unit: string, value: (row: Observation['value']) => number | null }
type Chart = 'timeline' | 'histogram' | 'ecdf' | 'box'
type SeriesPoint = { offset: number, time: string | null, value: string | null, artifact_id: string, row: number, gap_in_bucket: boolean }
type Series = { total: number, points: SeriesPoint[] }
type Value = { row: Observation, amount: number }

const props = defineProps<{ study: string, run: Run, attempt: Run['attempts'][number] }>()
const size = 40
const choices: Record<Kind, Metric[]> = {
  sender: [
    { id: 'rtt', name: 'Задержка подтверждения', unit: 'нс', value: row => difference(row, 'ack_received_ns', 'submitted_ns') },
    { id: 'framed', name: 'Размер кадра', unit: 'байт', value: row => numeric(row.framed_bytes) },
    { id: 'lag', name: 'Задержка подачи', unit: 'нс', value: row => difference(row, 'submitted_ns', 'scheduled_ns') },
  ],
  receiver: [{ id: 'processing', name: 'Обработка', unit: 'нс', value: row => difference(row, 'handled_ns', 'received_ns') }],
  resources: [
    { id: 'queue', name: 'Глубина очереди', unit: 'события', value: row => numeric(row.queue) },
    { id: 'cpu_cpp', name: 'CPU C++', unit: 'нс', value: row => participant(row, 'cpp', 'cpu_ns') },
    { id: 'cpu_java', name: 'CPU Java', unit: 'нс', value: row => participant(row, 'java', 'cpu_ns') },
    { id: 'rss_cpp', name: 'RSS C++', unit: 'байт', value: row => participant(row, 'cpp', 'rss') },
    { id: 'rss_java', name: 'RSS Java', unit: 'байт', value: row => participant(row, 'java', 'rss') },
    { id: 'gc', name: 'Время GC', unit: 'нс', value: row => numeric(row.gc_ns) },
    { id: 'disk', name: 'Занято на диске', unit: 'байт', value: row => numeric(row.disk_bytes) },
  ],
}
const kinds = computed<Kind[]>(() => {
  const result: Kind[] = ['sender']
  if (props.run.parameters.placement !== 'in_process') result.push('receiver')
  if (props.attempt.files.some(file => file.name === 'resource-index.json')) result.push('resources')
  return result
})
const kind = ref<Kind>('sender')
const metricId = ref('rtt')
const metric = computed(() => choices[kind.value].find(choice => choice.id === metricId.value) ?? choices[kind.value][0])
const chart = ref<Chart>('timeline')
const scope = ref<'page' | 'full'>('page')
const overview = ref<Series>()
const loadingSeries = ref(false)
const seriesError = ref('')
let seriesTicket = 0
const page = ref<Page>()
const opened = ref(false)
const current = ref<Observation>()
const busy = ref(false)
const error = ref('')
const canvas = ref<HTMLCanvasElement>()
const raw = ref<HTMLElement>()
let generation = 0
let coordinates: { x: number, y: number, row: Observation, offset?: number }[] = []
const resize = new ResizeObserver(draw)
const values = computed(() => (page.value?.rows ?? []).flatMap(row => {
  const amount = measuredValue(row)
  return amount === null ? [] : [{ row, amount }]
}).sort((left, right) => left.amount - right.amount))
const buckets = computed(() => {
  const bounds = metric.value.unit === 'байт' ? [0, 64, 256, 1024, 4096, 16384, 65536, 1048576]
    : metric.value.unit === 'события' ? [0, 1, 16, 64, 256, 512, 1024]
      : [0, 100, 1000, 10000, 100000, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11]
  return bounds.map((start, index) => {
    const end = bounds[index + 1]
    return { start, end, rows: values.value.filter(value => value.amount >= start && (end === undefined || value.amount < end)) }
  })
})
const box = computed(() => [0, .25, .5, .75, 1].map(rank => nearest(values.value, rank)))
const cdf = computed(() => values.value.flatMap((entry, index, input) =>
  input[index + 1]?.amount === entry.amount ? [] : [{ entry, fraction: (index + 1) / input.length }]))

function measuredValue(row: Observation) {
  return row.value.phase === 'warmup' ? null : metric.value.value(row.value)
}

function nearest(sorted: Value[], rank: number) {
  return sorted[Math.max(0, Math.ceil(sorted.length * rank) - 1)]?.amount ?? null
}

function numeric(value: unknown): number | null {
  if (typeof value !== 'number' && (typeof value !== 'string' || value === '')) return null
  const amount = Number(value)
  return Number.isFinite(amount) ? amount : null
}

function difference(row: Observation['value'], end: string, start: string) {
  const a = numeric(row[start]), b = numeric(row[end])
  return a === null || b === null || a > b ? null : b - a
}

function participant(row: Observation['value'], role: string, field: string) {
  const nodes = row.participants as Record<string, Record<string, unknown>> | undefined
  return numeric(nodes?.[role]?.[field])
}

function time(row: Observation['value']) {
  return numeric(row[kind.value === 'sender' ? 'scheduled_ns' : kind.value === 'receiver' ? 'received_ns' : 'elapsed_ns'])
}

function endpoint() {
  return path(props.study) + '/runs/' + encodeURIComponent(props.run.id)
    + '/attempts/' + encodeURIComponent(props.attempt.id) + '/observations'
}

async function load(offset = 0) {
  const ticket = ++generation
  busy.value = true
  error.value = ''
  current.value = undefined
  try {
    const query = new URLSearchParams({ kind: kind.value, offset: String(offset), limit: String(size) })
    const response = await api<Page>(endpoint() + '?' + query)
    if (generation === ticket) page.value = response
  } catch (reason) {
    if (generation === ticket) { page.value = undefined; error.value = explain(reason) }
  } finally { if (generation === ticket) busy.value = false }
}

function toggle(event: Event) {
  opened.value = (event.currentTarget as HTMLDetailsElement).open
  if (opened.value && !page.value) void load()
}

watch(kind, value => {
  metricId.value = choices[value][0].id
  page.value = undefined
  if (opened.value) void load()
})
async function loadSeries() {
  const ticket = ++seriesTicket
  const query = new URLSearchParams({ kind: kind.value, metric: metricId.value, bins: '100' })
  overview.value = undefined
  loadingSeries.value = true
  seriesError.value = ''
  try {
    const response = await api<Series>(endpoint() + '/series?' + query)
    if (ticket === seriesTicket) overview.value = response
  } catch (reason) { if (ticket === seriesTicket) seriesError.value = explain(reason) }
  finally { if (ticket === seriesTicket) loadingSeries.value = false }
}

watch(chart, mode => { if (mode !== 'timeline') scope.value = 'page' })
watch([scope, kind, metricId], () => {
  if (scope.value === 'full') void loadSeries()
  else { seriesTicket++; loadingSeries.value = false }
})
watch([page, metric, chart, scope, overview, canvas, opened], () => { void nextTick(draw) })
watch(canvas, (value, previous) => {
  if (previous) resize.unobserve(previous)
  if (value) resize.observe(value)
})
onMounted(() => { if (canvas.value) resize.observe(canvas.value) })
onBeforeUnmount(() => { generation++; seriesTicket++; resize.disconnect() })

function draw() {
  const element = canvas.value
  coordinates = []
  if (!element || !opened.value || !page.value) return
  const context = element.getContext('2d')
  if (!context) return
  const width = Math.max(240, element.clientWidth), height = 190
  const ratio = window.devicePixelRatio || 1
  element.width = width * ratio
  element.height = height * ratio
  context.scale(ratio, ratio)
  if (chart.value !== 'timeline') {
    drawDistribution(context, width, height)
    return
  }
  const data = scope.value === 'full' ? (overview.value?.points ?? []).map(point => ({
    row: { artifact_id: point.artifact_id, row: point.row, value: {} }, t: numeric(point.time), value: numeric(point.value),
    offset: point.offset, gap: point.gap_in_bucket,
  })) : page.value.rows.map(row => ({ row, t: time(row.value), value: measuredValue(row), offset: undefined, gap: false }))
  const xs = data.flatMap(point => point.t === null ? [] : [point.t])
  const ys = data.flatMap(point => point.value === null ? [] : [point.value])
  if (!xs.length || !ys.length) return
  const xStart = Math.min(...xs), xEnd = Math.max(...xs), yStart = Math.min(...ys), yEnd = Math.max(...ys)
  const left = 75, right = width - 18, top = 14, bottom = height - 33
  context.strokeStyle = '#64748b'
  context.fillStyle = getComputedStyle(element).color
  context.font = '12px system-ui'
  context.beginPath()
  context.moveTo(left, top)
  context.lineTo(left, bottom)
  context.lineTo(right, bottom)
  context.stroke()
  context.fillText(yEnd.toLocaleString('ru-RU'), 3, top + 8, 68)
  if (yStart !== yEnd) context.fillText(yStart.toLocaleString('ru-RU'), 3, bottom, 68)
  context.fillText((xStart / 1e6).toFixed(2) + ' мс', left, bottom + 20)
  const end = (xEnd / 1e6).toFixed(2) + ' мс'
  if (xStart !== xEnd) context.fillText(end, right - context.measureText(end).width, bottom + 20)
  context.strokeStyle = '#17847d'
  let connected = false
  context.beginPath()
  for (const point of data) {
    if (point.t === null || point.value === null) { connected = false; continue }
    const x = xStart === xEnd ? (left + right) / 2 : left + (point.t - xStart) / (xEnd - xStart) * (right - left)
    const y = yStart === yEnd ? (top + bottom) / 2 : bottom - (point.value - yStart) / (yEnd - yStart) * (bottom - top)
    if (connected && !point.gap) context.lineTo(x, y)
    else context.moveTo(x, y)
    connected = !point.gap
    coordinates.push({ x, y, row: point.row, offset: point.offset })
  }
  context.stroke()
  context.fillStyle = '#17847d'
  for (const { x, y } of coordinates) {
    context.beginPath()
    context.arc(x, y, 3, 0, 2 * Math.PI)
    context.fill()
  }
}

function drawDistribution(context: CanvasRenderingContext2D, width: number, height: number) {
  const left = 64, right = width - 18, top = 14, bottom = height - 31
  const amount = values.value.length
  if (!amount) return
  context.strokeStyle = '#64748b'
  context.fillStyle = '#64748b'
  context.font = '12px system-ui'
  context.beginPath()
  context.moveTo(left, top)
  context.lineTo(left, bottom)
  context.lineTo(right, bottom)
  context.stroke()
  context.fillText(metric.value.unit, right - 30, bottom + 20)
  if (chart.value === 'histogram') {
    const peak = Math.max(...buckets.value.map(bucket => bucket.rows.length), 1)
    const space = (right - left) / buckets.value.length
    context.fillText(String(peak), 4, top + 8)
    context.fillText('0', 4, bottom)
    context.fillStyle = '#17847d'
    buckets.value.forEach((bucket, index) => {
      const bar = bucket.rows.length * (bottom - top) / peak
      const x = left + index * space
      context.fillRect(x + 2, bottom - bar, Math.max(1, space - 4), bar)
      if (bucket.rows[0]) coordinates.push({ x: x + space / 2, y: bottom - bar, row: bucket.rows[0].row })
    })
    return
  }
  const low = values.value[0].amount, high = values.value.at(-1)!.amount
  const x = (n: number) => low === high ? (left + right) / 2 : left + (n - low) / (high - low) * (right - left)
  context.fillText(low.toLocaleString('ru-RU'), left, bottom + 19, (right - left) / 3)
  const highLabel = high.toLocaleString('ru-RU')
  if (low !== high) context.fillText(highLabel, Math.max(left, right - 92), bottom + 19, 62)
  context.strokeStyle = '#17847d'
  if (chart.value === 'ecdf') {
    context.fillText('100%', 4, top + 8)
    context.fillText('0%', 4, bottom)
    context.beginPath()
    context.moveTo(left, bottom)
    let before = bottom
    values.value.forEach((entry, index) => {
      const next = bottom - (index + 1) / amount * (bottom - top)
      context.lineTo(x(entry.amount), before)
      context.lineTo(x(entry.amount), next)
      coordinates.push({ x: x(entry.amount), y: next, row: entry.row })
      before = next
    })
    context.lineTo(right, top)
    context.stroke()
  } else {
    const [, lower, middle, upper] = box.value
    if (lower === null || middle === null || upper === null) return
    const y = (top + bottom) / 2
    context.beginPath()
    context.moveTo(x(low), y)
    context.lineTo(x(high), y)
    for (const end of [low, high]) { context.moveTo(x(end), y - 10); context.lineTo(x(end), y + 10) }
    context.stroke()
    context.fillStyle = '#c9ebe5'
    context.fillRect(x(lower), y - 25, Math.max(1, x(upper) - x(lower)), 50)
    context.strokeRect(x(lower), y - 25, Math.max(1, x(upper) - x(lower)), 50)
    context.beginPath()
    context.moveTo(x(middle), y - 25)
    context.lineTo(x(middle), y + 25)
    context.stroke()
  }
}

async function inspect(row: Observation) {
  current.value = row
  await nextTick()
  raw.value?.focus()
}

function pick(event: MouseEvent) {
  let best: typeof coordinates[number] | undefined
  let distance = 10
  for (const point of coordinates) {
    const delta = Math.hypot(event.offsetX - point.x, event.offsetY - point.y)
    if (delta < distance) { best = point; distance = delta }
  }
  if (best?.offset !== undefined) void openPoint(best.offset, best.row.artifact_id, best.row.row)
  else if (best) void inspect(best.row)
}

async function openPoint(offset: number, artifact: string, row: number) {
  await load(Math.floor(offset / size) * size)
  const match = page.value?.rows.find(value => value.artifact_id === artifact && value.row === row)
  if (match) await inspect(match)
}

const sourceNames: Record<Kind, string> = { sender: 'Отправитель', receiver: 'Получатель', resources: 'Ресурсы' }
const chartNames: Record<Chart, string> = { timeline: 'Временной ряд', histogram: 'Гистограмма', ecdf: 'Эмпирическая функция распределения', box: 'Диаграмма размаха' }
function rowName(row: Observation) {
  return String(row.value.correlation_id ?? row.value.sequence ?? row.row)
}
</script>

<template>
  <details @toggle="toggle">
    <summary>График и строки наблюдений</summary>
    <div class="actions observation-controls">
      <label>Источник <select v-model="kind"><option v-for="item in kinds" :key="item" :value="item">{{ sourceNames[item] }}</option></select></label>
      <label>Показатель <select v-model="metricId"><option v-for="item in choices[kind]" :key="item.id" :value="item.id">{{ item.name }}</option></select></label>
      <label>Вид графика <select v-model="chart"><option v-for="(name, key) in chartNames" :key="key" :value="key">{{ name }}</option></select></label>
    </div>
    <div v-if="chart === 'timeline'" class="actions" aria-label="Период графика">
      <button type="button" :aria-pressed="scope === 'page'" @click="scope = 'page'">Текущая страница</button>
      <button type="button" :aria-pressed="scope === 'full'" @click="scope = 'full'">Весь прогон</button>
    </div>
    <p v-if="loadingSeries" role="status">Чтение обзора прогона…</p>
    <p v-if="scope === 'full' && seriesError" class="error" role="alert">{{ seriesError }} <button type="button" @click="loadSeries">Повторить запрос</button></p>
    <p v-if="busy" role="status">Чтение наблюдений…</p>
    <p v-if="error" class="error" role="alert">{{ error }} <button type="button" @click="load()">Повторить запрос</button></p>
    <template v-if="page">
      <p>{{ label(page.validity) }} · {{ page.total }} строк · {{ metric.name }}, {{ metric.unit }}. На странице {{ values.length }} измерений.</p>
      <p v-if="run.parameters.level === 'transport'">Измерение {{ run.parameters.timing.measure_s }} с и дренирование
        {{ run.parameters.timing.drain_s }} с. Повтор {{ run.repeat_index + 1 }} из {{ run.parameters.repetitions }}.</p>
      <p v-if="!page.rows.length">Нет наблюдений в выбранном источнике.</p>
      <template v-else>
        <canvas ref="canvas" role="img" :aria-label="chartNames[chart] + ': ' + metric.name + ', ' + metric.unit" @click="pick" />
        <details v-if="scope === 'full' && overview?.points.length">
          <summary>Экстремумы прогона и пропуски · {{ overview.total }} строк</summary>
          <table class="report"><caption>Точки обзора · {{ metric.unit }}</caption>
            <thead><tr><th>Время, нс</th><th>Значение</th><th>Исходная строка</th></tr></thead>
            <tbody><tr v-for="point in overview.points" :key="point.offset"><td>{{ point.time ?? '—' }}</td>
              <td>{{ point.value ?? 'Пропуск' }}</td><td><button type="button" @click="openPoint(point.offset, point.artifact_id, point.row)">Открыть строку {{ point.offset + 1 }}</button></td>
            </tr></tbody>
          </table>
        </details>
        <table v-if="chart === 'histogram'" class="report">
          <caption>Корзины гистограммы · {{ metric.unit }}</caption>
          <thead><tr><th>От (включительно)</th><th>До (исключая)</th><th>Число наблюдений</th></tr></thead>
          <tbody><tr v-for="bucket in buckets" :key="bucket.start"><th scope="row">{{ bucket.start }}</th>
            <td>{{ bucket.end ?? '∞' }}</td><td>{{ bucket.rows.length }}</td></tr></tbody>
        </table>
        <table v-else-if="chart === 'box'" class="report">
          <caption>Минимум, квартили и максимум · {{ metric.unit }}</caption>
          <thead><tr><th v-for="name in ['Минимум', 'p25', 'p50', 'p75', 'Максимум']" :key="name">{{ name }}</th></tr></thead>
          <tbody><tr><td v-for="(amount, index) in box" :key="index">{{ amount ?? '—' }}</td></tr></tbody>
        </table>
        <table v-else-if="chart === 'ecdf'" class="report">
          <caption>Эмпирическая функция распределения · {{ metric.unit }}</caption>
          <thead><tr><th>Значение</th><th>Наблюдений не больше значения, %</th><th>Исходная строка</th></tr></thead>
          <tbody><tr v-for="point in cdf" :key="point.entry.amount"><th scope="row">{{ point.entry.amount }}</th>
            <td>{{ (point.fraction * 100).toFixed(2) }}</td><td><button type="button" @click="inspect(point.entry.row)">Открыть</button></td></tr></tbody>
        </table>
        <table class="report">
          <caption>{{ metric.name }} · строки {{ page.offset + 1 }}–{{ page.offset + page.rows.length }}</caption>
          <thead><tr><th>Источник события</th><th>Время, нс</th><th>Значение, {{ metric.unit }}</th><th>Исходная строка</th></tr></thead>
          <tbody><tr v-for="(row, index) in page.rows" :key="row.artifact_id + ':' + row.row">
            <th scope="row">{{ rowName(row) }}<template v-if="row.value.phase === 'warmup'"> · прогрев</template></th>
            <td>{{ time(row.value) ?? '—' }}</td><td>{{ metric.value(row.value) ?? '—' }}</td>
            <td><button type="button" :aria-label="'Открыть строку ' + (page.offset + index + 1) + ', событие ' + rowName(row)"
              @click="inspect(row)">Открыть</button></td>
          </tr></tbody>
        </table>
        <div class="actions">
          <button type="button" :disabled="busy || !page.offset" @click="load(Math.max(0, page.offset - size))">Предыдущие строки</button>
          <button type="button" :disabled="busy || page.next === null" @click="load(page.next ?? 0)">Следующие строки</button>
        </div>
      </template>
      <section v-if="current" class="series" aria-label="Исходное наблюдение">
        <p>Попытка {{ attempt.id }} · строка {{ current.row + 1 }} в файле {{ current.artifact_id }}</p>
        <pre ref="raw" tabindex="-1">{{ JSON.stringify(current.value, null, 2) }}</pre>
      </section>
    </template>
  </details>
</template>

<style scoped>
canvas { width: 100%; height: 190px; }
.observation-controls label { display: grid; gap: .25rem; }
pre { overflow-wrap: anywhere; white-space: pre-wrap; }
</style>
