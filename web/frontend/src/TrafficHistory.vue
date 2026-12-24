<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import ActivityReport from './ActivityReport.vue'
import ActivityAudit from './ActivityAudit.vue'
import { api, errorMessage } from './api'
import { count } from './format'
import type { Snapshot, TrafficPoint } from './device'

const props = defineProps<{id: string; snapshot?: Snapshot; contact?: string; online: boolean; report?: boolean; administrator?: boolean}>()
const ranges = [{ minutes: 1, title: '1 мин' }, { minutes: 5, title: '5 мин' }, { minutes: 60, title: '1 час' }, { minutes: 1440, title: 'Сутки' }]
if (props.report) ranges.push({minutes:10080,title:'7 дней'},{minutes:43200,title:'30 дней'})
const minutes = ref(props.report ? 1440 : 5)
const refresh = ref(0)
const series = [
  { title: 'Скорость', keys: ['in_bps', 'out_bps'], labels: ['Входящий', 'Исходящий'] },
  { title: 'Решения', keys: ['allowed_pps', 'blocked_pps'], labels: ['Пропущено', 'Заблокировано'] },
  { title: 'Ресурсы', keys: ['cpu_percent','memory_percent'], labels: ['CPU','Память'] },
  { title: 'Число тревог', keys: ['alerts'], labels: ['Получено'] },
] as const
const metric = ref(1)
const history = ref<TrafficPoint[]>([])
const error = ref('')
const loading = ref(false)
const metrics = computed(() => props.snapshot?.metrics)
const traffic = computed(() => metrics.value?.traffic)
const ram = computed(() => Number(metrics.value?.memory_used_kib) * 100 / Number(metrics.value?.memory_total_kib))
const uptime = computed(() => {
  const s = metrics.value?.uptime_seconds
  if (s == null) return '—'
  return [Math.floor(s/3600), Math.floor(s%3600/60), s%60].map(n => String(n).padStart(2,'0')).join(':')
})
function percent(n?:number) { return n != null && Number.isFinite(n) ? Math.round(n) + ' %' : '—' }
function rate(n?:number) {
  if (n == null) return '—'
  const unit = n >= 1e9 ? 3 : n >= 1e6 ? 2 : n >= 1e3 ? 1 : 0
  return (n/1000**unit).toLocaleString('ru-RU',{maximumFractionDigits:2}) + [' бит/с',' кбит/с',' Мбит/с',' Гбит/с'][unit]
}
const index = ref<number>()
let generation = 0
const path = computed(() => '/api/devices/' + encodeURIComponent(props.id) + '/history?minutes=' + minutes.value)
watch([path,refresh], async ([url]) => {
  const ticket = ++generation
  error.value = ''
  loading.value = true
  history.value = []
  index.value = undefined
  try {
    const data = await api<{points: TrafficPoint[]}>(url)
    if (ticket === generation) history.value = data.points ?? []
  } catch (reason) { if (ticket === generation) error.value = errorMessage(reason) }
  finally { if (ticket === generation) loading.value = false }
}, {immediate:true})
watch([() => props.contact, () => props.snapshot?.alerts_total], ([contact,total], [,previous]) => {
  if (props.report || !props.online || !contact || !metrics.value) return
  const time = Date.parse(contact)
  if (!Number.isFinite(time) || time <= (history.value.at(-1)?.time ?? 0)) return
  const delta = Number(total) - Number(previous)
  const alerts = Number.isSafeInteger(delta) && delta >= 0 ? delta : undefined
  history.value.push({time, ...traffic.value, alerts, cpu_percent:metrics.value.cpu_percent, memory_percent:ram.value})
  history.value = history.value.filter(p=>p.time >= time - minutes.value*60000)
  if (history.value.length > 900) refresh.value++
})
const selected = computed(() => series[metric.value])
const points = computed(() => history.value.filter(p => selected.value.keys.some(key=>Number.isFinite(p[key]))))
const last = computed(() => points.value.length - 1)
const position = computed(() => Math.min(index.value ?? last.value,last.value))
const end = computed(() => points.value.at(-1)?.time ?? Date.now())
const maximum = computed(() => metric.value === 2 ? 100 : Math.max(1,...points.value.flatMap(p=>selected.value.keys.map(k=>p[k]??0))))
function x(time:number) { return 1000 * (1-(end.value-time)/(minutes.value*60000)) }
function format(value?:number) {
  if (metric.value === 0) return rate(value)
  if (metric.value === 2) return percent(value)
  if (metric.value === 3) return count(value)
  return value == null ? '—' : value.toLocaleString('ru-RU',{maximumFractionDigits:1}) + ' пак/с'
}
function stamp(t:number) { return minutes.value >= 1440 ? new Date(t).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'}) : new Date(t).toLocaleTimeString('ru-RU') }
const lines = computed(() => selected.value.keys.map((key, i) => {
  let previous: number | undefined
  let drawn = false
  let gap = false
  const d = history.value.map(point => {
    const value = point[key]
    if (value == null || !Number.isFinite(value)) {
      previous = undefined
      return ''
    }
    const start = previous == null || point.time - previous > Math.max(8000, minutes.value * 500)
    if (start && drawn) gap = true
    previous = point.time
    drawn = true
    const y = 134 - 128 * Math.max(0, value) / maximum.value
    return (start ? 'M' : 'L') + x(point.time) + ' ' + y + ' h.1'
  }).join(' ')
  return { d, gap, label: selected.value.labels[i], value: format(points.value[position.value]?.[key]) }
}))
const ticks = computed(() => [1, .75, .5, .25, 0].map(fraction => format(maximum.value * fraction)))
const period = computed(() => ranges.find(range => range.minutes === minutes.value)?.title ?? '')
function pick(e: PointerEvent) {
  const bounds = (e.currentTarget as HTMLElement).getBoundingClientRect()
  const at = (e.clientX-bounds.left)/bounds.width*1000
  const nearest = points.value.findIndex(p=>x(p.time)>=at)
  index.value = nearest < 0 ? undefined : nearest
}
</script>

<template>
  <section id="traffic-history" class="panel" tabindex="-1">
    <div class="panel-title"><h2>Трафик и ресурсы <small v-if="report">Период · {{ period }}</small></h2>
      <div class="actions"><button v-for="r in ranges" :key="r.minutes" :aria-pressed="minutes===r.minutes"
        @click="minutes=r.minutes">{{ r.title }}</button></div>
    </div>
    <ActivityReport v-if="report" :device="id" :points="history" :period="minutes" @refresh="refresh++"/>
    <div class="panel-title"><div class="actions">
      <button v-for="(s,i) in series" :key="s.title" :aria-pressed="metric===i" @click="metric=i;index=undefined">{{ s.title }}</button>
    </div><span class="muted">{{ report ? 'Отчёт' : online ? 'Последний снимок' : 'Архив' }}<template v-if="points.length"> · шкала до {{ format(maximum) }}</template></span></div>
    <p v-if="error">История недоступна. {{ error }}</p>
    <p v-if="loading" role="status">Загружаем историю…</p>
    <p v-else-if="!error && !points.length">Пока нет измерений за этот период.</p>
    <template v-if="points.length">
      <div class="legend"><b>{{ stamp(points[position].time) }}</b><span v-for="line in lines" :key="line.label">{{ line.label }} · {{ line.value }}</span></div>
      <div class="chart-frame">
        <div class="axis" aria-hidden="true"><span v-for="(tick, i) in ticks" :key="i">{{ tick }}</span></div>
        <div class="graph" @pointermove="pick" @pointerleave="index=undefined" @pointerdown="pick">
        <svg viewBox="0 0 1000 140" preserveAspectRatio="none" aria-hidden="true">
          <path v-for="n in 5" :key="n" :d="'M0 '+(6+(n-1)*32)+'h1000'" stroke="#e1e9f4"/>
          <path v-for="(l,i) in lines" :key="l.label" :d="l.d" fill="none" stroke-width="2.4" stroke-linecap="round"
                :stroke="i ? 'var(--comparison-candidate)' : 'var(--comparison-control)'"
                :stroke-dasharray="i ? '5 3' : undefined" vector-effect="non-scaling-stroke"/>
          <path :d="'M'+x(points[position].time)+' 0v140'" stroke="#8597af" stroke-dasharray="4 4"/>
        </svg>
        </div>
      </div>
      <p v-if="lines.some(line => line.gap)">Разрыв линии · нет данных</p>
      <div class="panel-title muted"><span>{{ stamp(end-minutes*60000) }}</span><span>{{ stamp(end) }}</span></div>
      <input type="range" min="0" :max="last" :value="position" aria-label="История трафика"
        :aria-valuetext="stamp(points[position].time) + ' ' + lines.map(l=>l.label + ' ' + l.value).join(', ')"
        @input="index=Number(($event.target as HTMLInputElement).value)">
    </template>
    <details v-if="!report" class="traffic-totals">
      <summary>Счётчики и ресурсы</summary>
    <div class="values">
      <div>↓ Входящий<b>{{ rate(traffic?.in_bps) }}</b></div>
      <div>↑ Исходящий<b>{{ rate(traffic?.out_bps) }}</b></div>
      <div>Пропущено<b>{{ count(traffic?.allowed) }}</b></div>
      <div>Заблокировано<b>{{ count(traffic?.blocked) }}</b></div>
      <div>CPU / память<b>{{ percent(metrics?.cpu_percent) }} / {{ percent(ram) }}</b></div>
      <div>Работа adsd<b>{{ uptime }}</b></div>
    </div>
    </details>
  </section>
  <ActivityAudit v-if="report && administrator" :device="id" :period="minutes" :refresh="refresh" />
</template>
<style scoped>
.values { display:grid; grid-template-columns: repeat(auto-fit,minmax(135px,1fr)); gap:14px; padding:16px 0; border-block:1px solid var(--border); font-size:.84rem; color:var(--muted) }
.values b {display:block; font-size:1.04rem; color:var(--ink); margin-top:4px; font-variant-numeric:tabular-nums }
button[aria-pressed=true] { background: var(--accent-soft); color: var(--accent-strong); border-color: #86baaa }
.actions {gap:4px}
button {font-size:.84rem; min-height:34px; padding:6px 10px}
h2 small { font-size: .83rem; font-weight: 500; color: var(--muted); margin-top: .25rem }
.chart-frame { display: grid; grid-template-columns: max-content minmax(0, 1fr); align-items: stretch; gap: .55rem }
.axis { display: flex; flex-direction: column; justify-content: space-between; font-size: .72rem; color: var(--muted); font-variant-numeric: tabular-nums }
.graph { min-width: 0; overflow: hidden; touch-action: pan-y }
.graph svg { display: block; width: 100%; height: clamp(132px, 15vw, 240px) }
.traffic-totals { padding-top: .65rem }
.traffic-totals .values { margin-top: .65rem }
.legend span {color:var(--blue)}
.legend span + span { color: var(--comparison-candidate) }
input {width:100%;min-height:20px; padding:0; margin:4px 0 0}
</style>
