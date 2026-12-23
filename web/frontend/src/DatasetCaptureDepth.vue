<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { HttpError, saveBlob } from './api'
import { compareDatasets, comparisonReasons, metricLabels, type DatasetSource, type Detector } from './datasetComparison'
import { deltaText } from './datasetComparisonLabels'
import { depthMetrics, intervalProtocol, loadSlices, pairedInterval, type Slices } from './datasetDepth'

const props = defineProps<{ control: DatasetSource, candidate?: DatasetSource, detector: Detector }>()
const emit = defineEmits<{ open: [source: DatasetSource] }>()
const results = ref<{ source: DatasetSource, slices?: Slices, error?: string }[]>([])
const active = ref('')
const loading = ref(false)
watch([() => props.control, () => props.candidate], async ([control, candidate], _, onCleanup) => {
  const request = new AbortController()
  onCleanup(() => request.abort())
  results.value = []
  active.value = ''
  loading.value = true
  const sources = candidate ? [control, candidate] : [control]
  const loaded = await Promise.all(sources.map(async source => {
    try {
      return { source, slices: await loadSlices(source, request.signal) }
    } catch (error) {
      const message = error instanceof HttpError && [403, 404].includes(error.status)
        ? 'Источник разрезов недоступен.' : error instanceof Error ? error.message : 'Ошибка загрузки разрезов.'
      return { source, error: message }
    }
  }))
  if (!request.signal.aborted) { results.value = loaded; loading.value = false }
}, { immediate: true })
const options = computed(() => {
  const available = new Map<string, string>()
  for (const result of results.value) {
    for (const group of result.slices?.groups ?? []) available.set('group/' + group.id, 'Группа · ' + group.id)
    for (const capture of result.slices?.captures ?? []) available.set('capture/' + capture.id, 'Захват · ' + capture.id)
  }
  return [...available.entries()]
})
const selected = computed(() => results.value.map(result => {
  const [kind, ...id] = (active.value || options.value[0]?.[0] || '').split('/')
  const slices = result.slices
  const capture = kind === 'capture' ? slices?.captures.find(item => item.id === id.join('/')) : undefined
  const slice = capture ?? (kind === 'group' ? slices?.groups.find(item => item.id === id.join('/')) : undefined)
  const group = capture?.group ?? slice?.id
  const detailFilters = result.slices?.label_format === 'scenario'
    ? { detector: props.detector, unit_id: group }
    : { detector: props.detector, capture_id: capture?.id }
  return { ...result, capture, metrics: slice?.detectors[props.detector], detailFilters }
}))
const intervals = computed(() => {
  if (!props.candidate) return []
  const comparison = compareDatasets(props.control.report, props.candidate.report, props.detector, 'configuration')
  const first = results.value[0]?.slices, second = results.value[1]?.slices
  return depthMetrics.map(key => {
    const delta = comparison[key]
    const interval = delta.delta !== null && first && second ? pairedInterval(first, second, props.detector, key) : undefined
    return { key, delta, interval }
  })
})
function exportIntervals() {
  const [first, second] = results.value
  if (!first?.slices || !second?.slices) return
  const sources = [first, second].map(item => ({
    job: item.source.job, path: item.source.path, report_sha256: item.slices?.report_sha256,
    cohort_sha256: item.slices?.cohort.evaluated_sha256,
  }))
  const document = { format_version: 1, ...intervalProtocol, confidence: 0.95,
    random: 'xorshift32', quantiles: 'linear', detector: props.detector, sources, metrics: intervals.value }
  saveBlob(new Blob([JSON.stringify(document, null, 2) + '\n'], { type: 'application/json' }), 'intervals.json')
}

const display = (number: number) => new Intl.NumberFormat('ru', { maximumFractionDigits: 2 }).format(number)
</script>

<template>
  <div class="depth-content">
    <p v-if="loading" role="status">Загружаем разрезы…</p>
    <template v-else>
      <label v-if="options.length">Захват или группа
        <select :value="active || options[0]?.[0]" @change="active = ($event.target as HTMLSelectElement).value">
          <option v-for="[value, label] in options" :key="value" :value="value">{{ label }}</option>
        </select>
      </label>
      <div class="depth-sides">
        <section v-for="(row, index) in selected" :key="index" class="depth-side">
          <h4>{{ index === 0 ? 'Контроль' : 'Кандидат' }} · {{ detector.toUpperCase() }}</h4>
          <p v-if="row.error" role="alert">{{ row.error }}</p>
          <p v-else-if="!row.slices">Разрезы недоступны для этого отчёта.</p>
          <p v-else-if="!row.metrics">Разрез отсутствует в этом отчёте.</p>
          <template v-else>
            <p v-if="row.slices?.cohort.status === 'partial'">В отчёт вошла часть захватов.</p>
            <p v-if="row.capture">Пакеты {{ row.capture.accepted }} / {{ row.capture.records }} · тревоги {{ row.capture.alerts[detector] }}</p>
            <p v-if="row.capture && row.slices?.label_format === 'scenario'">Матрица ошибок доступна для всей группы сценария.</p>
            <p v-else>TP {{ row.metrics.confusion.TP }} · FP {{ row.metrics.confusion.FP }} · TN {{ row.metrics.confusion.TN }} · FN {{ row.metrics.confusion.FN }}</p>
            <p>Оценено {{ row.metrics.scored }} / {{ row.metrics.eligible }} · исключено {{ row.metrics.inapplicable }} · неизвестно {{ row.metrics.unknown }}</p>
            <p>Обычный трафик {{ display(Number(row.metrics.benign_exposure_ns) / 1e9) }} с · тревоги {{ row.metrics.benign_alerts }} · EOF {{ row.metrics.eof_alerts }}</p>
            <p>Задержка · {{ row.metrics.latency.median_ns === null ? 'нет измерений' : display(Number(row.metrics.latency.median_ns) / 1e6) + ' мс' }}</p>
            <p>Эпизоды: измерено {{ row.metrics.latency.measured }} из {{ row.metrics.latency.confirmed }} · пропущено {{ row.metrics.latency.missed }} · только EOF {{ row.metrics.latency.eof_only }} · начало неизвестно {{ row.metrics.latency.unconfirmed }}</p>
            <dl class="depth-values" v-if="!(row.capture && row.slices?.label_format === 'scenario')">
              <div v-for="key in depthMetrics" :key="key">
                <dt>{{ metricLabels[key] }}</dt>
                <dd>{{ row.metrics[key].value === null ? '—' : display((row.metrics[key].value ?? 0) * (key === 'false_alerts_per_hour' ? 1 : 100)) + (key === 'false_alerts_per_hour' ? ' тревог/ч' : ' %') }}</dd>
              </div>
            </dl>
          </template>
          <button type="button" class="link" @click="emit('open', row.source)">Открыть источник</button>
          <button v-if="row.metrics && row.source.detailPath" type="button" class="link"
            @click="emit('open', { ...row.source, path: row.source.detailPath, detailFilters: row.detailFilters })">Наблюдения разреза</button>
        </section>
      </div>
      <section v-if="intervals.length" aria-label="Устойчивость дельты по всей выборке">
        <h4>Устойчивость дельты по всей выборке</h4>
        <details>
          <summary>Как рассчитан интервал</summary>
          <p>Парный кластерный бутстрэп, 95 % · {{ intervalProtocol.replicates }} реплик · seed {{ intervalProtocol.seed }}. Части общего захвата, сценария и известного источника зависимости выбираются вместе.</p>
        </details>
        <button v-if="results.every(result => result.slices)" type="button" @click="exportIntervals">Скачать расчёт интервалов</button>
        <ul class="depth-intervals">
          <li v-for="{ key, delta, interval } in intervals" :key="key">
            <strong>{{ metricLabels[key] }}</strong> · {{ deltaText(key, delta) }}
            <template v-if="delta.reason"> · {{ comparisonReasons[delta.reason] }}</template>
            <template v-else-if="interval">
              · Пар в расчёте {{ interval.pairs }}
              <template v-if="interval.bounds"> · 95 % [{{ display(interval.bounds[0]) }}; {{ display(interval.bounds[1]) }}] {{ key === 'false_alerts_per_hour' ? 'тревог/ч' : 'п. п.' }}<template v-if="interval.bounds[0] <= 0 && interval.bounds[1] >= 0"> · направление неопределённо</template></template>
              <template v-else> · {{ interval.reason }}</template>
              <template v-if="interval.valid !== null"> · пригодных реплик {{ display(interval.valid * 100) }} %</template>
              <template v-if="interval.exposureHours !== null"> · {{ display(interval.exposureHours) }} ч</template>
            </template>
            <template v-else> · Разрезы обоих отчётов нужны для расчёта интервала.</template>
          </li>
        </ul>
      </section>
    </template>
  </div>
</template>

<style scoped>
.depth-content, .depth-side, .depth-intervals { display: grid; gap: .55rem }
.depth-content { margin-top: .65rem; overflow-wrap: anywhere }
.depth-sides { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 16rem), 1fr)); gap: .6rem }
.depth-side { align-content: start; padding: .7rem; border: 1px solid var(--border); border-radius: 8px }
.depth-values { display: flex; flex-wrap: wrap; gap: .45rem }
.depth-values div { padding: .35rem; background: #f3f5fa; border-radius: 4px }
.depth-intervals { list-style: none; padding: .45rem 0 }
</style>
