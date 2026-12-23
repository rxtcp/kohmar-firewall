<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { api, download, errorMessage } from './api'
import DatasetCaptureDepth from './DatasetCaptureDepth.vue'
import DatasetComparisonChart from './DatasetComparisonChart.vue'
import { type DatasetJob, type DatasetSource, type Detector, readDatasetReport } from './datasetComparison'
import { datasetName, f1Ticks } from './datasetComparisonLabels'

type Point = { f1: number | null, precision: number | null, recall: number | null, false_alerts_per_hour: number | null,
  threshold: number, eligible: number, scored: number, latency: { median_ns: string | null }, confusion: Record<string, number> }
type ObservedPair = { control: Point, candidate: Point, f1_delta_pp: number | null }
type OriginalReports = { control_report: string, candidate_report: string }
type Transfer = OriginalReports & {
  source: string, target: string, groups: number, detectors: Record<Detector, ObservedPair>
  control_profile?: string, candidate_profile?: string, control_training_groups?: number, candidate_training_groups?: number
}
type Study = { format_version: 1, kind: 'transfer', comparisons: Transfer[] } | {
  format_version: 1, kind: 'threshold', detector: Detector, source: string, target: string, validation: string,
  selected: number | null, max_rate: number, min_recall: number | null, baseline: number,
  grid: (Point & { report: string })[], test?: OriginalReports & ObservedPair,
}
const props = defineProps<{ jobs: DatasetJob[], detector: Detector }>()
const emit = defineEmits<{ open: [source: DatasetSource] }>()
const imports = computed(() => props.jobs.filter(job => job.options.mode === 'import'))
const job = ref('')
const paths = ref<string[]>([])
const report = ref('')
const study = ref<Study>()
const error = ref('')
const busy = ref(false)
const inspected = ref<DatasetSource[]>([])
const inspecting = ref(false)
const shownMetric = ref<'f1' | 'recall' | 'false_alerts_per_hour'>('f1')
let request: AbortController | undefined
onUnmounted(() => request?.abort())
const endpoint = () => '/api/experiments/' + encodeURIComponent(job.value)
const importLabel = (item: DatasetJob) => new Date(item.created_at).toLocaleString('ru') + ' · ' + item.id.slice(-8)
const studyPaths = computed(() => paths.value.filter(path => /(?:^|\/)depth-study\.json$/.test(path)))

watch([job, () => imports.value.some(item => item.id === job.value)], async ([id, exists], _, onCleanup) => {
  paths.value = []; report.value = ''; error.value = ''
  if (!id) return
  if (!exists) { error.value = 'Задание недоступно.'; return }
  const controller = new AbortController()
  onCleanup(() => controller.abort())
  try {
    const result = await api<{ artifacts: { path: string }[] }>(endpoint(), { signal: controller.signal })
    controller.signal.throwIfAborted()
    paths.value = result.artifacts.map(item => item.path)
    if (studyPaths.value.length === 1) report.value = studyPaths.value[0]
    if (!studyPaths.value.length) error.value = 'В задании нет depth-study.json.'
  } catch (reason) { if (!controller.signal.aborted) error.value = errorMessage(reason) }
})

const validNumber = (value: unknown) => typeof value === 'number' && Number.isFinite(value)
const validPoint = (value: Point) => value && [value.f1, value.precision, value.recall, value.false_alerts_per_hour]
  .every(metric => metric === null || validNumber(metric)) && validNumber(value.threshold) && validNumber(value.eligible) &&
  validNumber(value.scored) && value.latency && value.confusion
const validPair = (pair: ObservedPair) => pair && validPoint(pair.control) && validPoint(pair.candidate) &&
  (pair.f1_delta_pp === null || validNumber(pair.f1_delta_pp))
const validPaths = (pair: OriginalReports) => typeof pair.control_report === 'string' && typeof pair.candidate_report === 'string'
function validStudy(value: Study) {
  if (value?.format_version !== 1) return false
  if (value.kind === 'transfer') return Array.isArray(value.comparisons) && value.comparisons.every(item =>
    item && validPaths(item) && typeof item.source === 'string' && typeof item.target === 'string' && validNumber(item.groups) &&
    validPair(item.detectors?.pst) && validPair(item.detectors?.som))
  return value.kind === 'threshold' && ['pst', 'som'].includes(value.detector) && [value.source, value.target, value.validation]
    .every(dataset => typeof dataset === 'string') && Array.isArray(value.grid) && value.grid.every(validPoint) &&
    (value.selected === null || validNumber(value.selected)) && validNumber(value.max_rate) &&
    validNumber(value.baseline) && (!value.test || validPair(value.test) && validPaths(value.test))
}
watch([job, report], async ([id, path], _, onCleanup) => {
  request?.abort(); inspected.value = []; inspecting.value = false; study.value = undefined; busy.value = false
  if (!id || !path || !studyPaths.value.includes(path)) return
  const controller = new AbortController()
  onCleanup(() => controller.abort())
  error.value = ''; busy.value = true
  try {
    const result = await api<Study>(endpoint() + '/report?' + new URLSearchParams({ path }), { signal: controller.signal })
    controller.signal.throwIfAborted()
    if (!validStudy(result)) throw Error('Формат исследования не поддерживается или повреждён.')
    study.value = result
  } catch (reason) { if (!controller.signal.aborted) error.value = errorMessage(reason) }
  finally { if (!controller.signal.aborted) busy.value = false }
})
async function openPair(pair: OriginalReports) {
  request?.abort(); inspected.value = []; inspecting.value = true; error.value = ''
  const controller = new AbortController()
  request = controller
  const parent = report.value.slice(0, report.value.lastIndexOf('/') + 1)
  const id = job.value
  try {
    const loaded = await Promise.all([pair.control_report, pair.candidate_report].map(async relative => {
      const path = parent + relative
      if (!paths.value.includes(path) || !path.endsWith('/metrics.json')) throw Error('Исходные отчёты отсутствуют в импортированном каталоге.')
      const sibling = (file: string) => path.slice(0, path.lastIndexOf('/') + 1) + file
      const present = (file: string) => paths.value.includes(sibling(file)) ? sibling(file) : undefined
      return { job: id, path, imported: true, slicePath: present('slices.json'), detailPath: present('details.jsonl'),
        report: readDatasetReport(await api<unknown>(endpoint() + '/report?' + new URLSearchParams({ path }), { signal: controller.signal })) }
    }))
    controller.signal.throwIfAborted()
    inspected.value = loaded
  } catch (reason) { if (!controller.signal.aborted) error.value = errorMessage(reason) }
  finally { if (!controller.signal.aborted) inspecting.value = false }
}
async function downloadPassport(relative: string) {
  const path = report.value.slice(0, report.value.lastIndexOf('/') + 1) + relative
  if (!paths.value.includes(path)) { error.value = 'Паспорт отсутствует в импортированном каталоге.'; return }
  try { await download(endpoint() + '/download?' + new URLSearchParams({ path }), relative.split('/').at(-1)!) }
  catch (reason) { error.value = errorMessage(reason) }
}
const display = (number: number | null, scale = 1) => number === null ? '—' : new Intl.NumberFormat('ru', { maximumFractionDigits: 2 }).format(number * scale)
const thresholdPoints = computed(() => study.value?.kind === 'threshold' ? study.value.grid.map(point => {
  const value = point[shownMetric.value]
  const isRate = shownMetric.value === 'false_alerts_per_hour'
  return {
    label: 'Порог ' + point.threshold + (study.value?.kind === 'threshold' && point.threshold === study.value.selected ? ' · выбран' : ''),
    value, text: value === null ? '—' : display(value, isRate ? 1 : 100) + (isRate ? ' тревог/ч' : ' %'),
    details: ['F1 ' + display(point.f1, 100) + ' %', 'Ложные тревоги/ч ' + display(point.false_alerts_per_hour),
      'Recall ' + display(point.recall, 100) + ' %', 'Оценено ' + point.scored + ' / ' + point.eligible],
  }
}) : [])
const maximum = computed(() => shownMetric.value === 'false_alerts_per_hour'
  ? Math.max(1, ...thresholdPoints.value.map(point => point.value ?? 0)) : 1)
const ticks = computed(() => shownMetric.value === 'false_alerts_per_hour'
  ? [0, .25, .5, .75, 1].map(fraction => display(maximum.value * fraction)) : f1Ticks)

</script>

<template>
  <div class="research-results">
    <label>Импортированное задание
      <select v-model="job">
        <option value="">Выберите задание</option>
        <option v-for="item in imports" :key="item.id" :value="item.id">{{ importLabel(item) }}</option>
      </select>
    </label>
    <p v-if="!imports.length">Импортируйте каталог с depth-study.json и исходными отчётами.</p>
    <label v-if="studyPaths.length > 1">Сводка исследования
      <select v-model="report"><option value="">Выберите сводку</option><option v-for="path in studyPaths" :key="path">{{ path }}</option></select>
    </label>
    <p v-if="busy || inspecting" role="status">Загружаем исследование…</p>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="study?.kind === 'transfer'">
      <h4>Перенос профилей · {{ detector.toUpperCase() }}</h4>
      <section v-for="item in study.comparisons" :key="item.source + item.target" class="research-result">
        <h5>{{ datasetName(item.source) }} → {{ datasetName(item.target) }}</h5>
        <p>Целевой тест · {{ item.groups }} групп</p>
        <p v-if="item.control_training_groups !== undefined && item.candidate_training_groups !== undefined">
          Обучающие группы · локальный {{ item.control_training_groups }} · перенос {{ item.candidate_training_groups }}
        </p>
        <p>F1 · локальный {{ display(item.detectors[detector].control.f1, 100) }} % · перенос {{ display(item.detectors[detector].candidate.f1, 100) }} % · Δ {{ display(item.detectors[detector].f1_delta_pp) }} п. п.</p>
        <p>Оценено · локальный {{ item.detectors[detector].control.scored }} / {{ item.detectors[detector].control.eligible }} · перенос {{ item.detectors[detector].candidate.scored }} / {{ item.detectors[detector].candidate.eligible }}</p>
        <div class="research-actions">
          <button type="button" @click="openPair(item)">Открыть пару на {{ datasetName(item.target) }}</button>
          <button v-if="item.control_profile" type="button" class="link" @click="downloadPassport(item.control_profile)">Паспорт локального профиля</button>
          <button v-if="item.candidate_profile" type="button" class="link" @click="downloadPassport(item.candidate_profile)">Паспорт перенесённого профиля</button>
        </div>
      </section>
    </template>
    <template v-else-if="study?.kind === 'threshold'">
      <h4>Подбор порога · {{ study.detector.toUpperCase() }}</h4>
      <p>Валидация · {{ datasetName(study.validation) }} · лимит {{ display(study.max_rate) }} тревог/ч</p>
      <p>Исходный порог {{ study.baseline }} · {{ study.selected === null ? 'ни один порог не удовлетворяет условиям' : 'выбран порог ' + study.selected }}</p>
      <label>Метрика валидации
        <select v-model="shownMetric">
          <option value="f1">F1</option><option value="recall">Recall</option>
          <option value="false_alerts_per_hour">Ложные тревоги в час</option>
        </select>
      </label>
      <DatasetComparisonChart :points="thresholdPoints" :maximum="maximum" :ticks="ticks" />
      <section v-if="study.test" class="research-result">
        <h5>Итоговый тест · {{ datasetName(study.target) }}</h5>
        <p>F1 {{ display(study.test.control.f1, 100) }} % → {{ display(study.test.candidate.f1, 100) }} % · Δ {{ display(study.test.f1_delta_pp) }} п. п.</p>
        <p>Оценено {{ study.test.control.scored }} / {{ study.test.control.eligible }} → {{ study.test.candidate.scored }} / {{ study.test.candidate.eligible }}</p>
        <p>Ложные тревоги/ч {{ display(study.test.control.false_alerts_per_hour) }} → {{ display(study.test.candidate.false_alerts_per_hour) }}</p>
        <p>Медиана задержки {{ study.test.control.latency.median_ns ?? '—' }} → {{ study.test.candidate.latency.median_ns ?? '—' }} нс</p>
        <button type="button" @click="openPair(study.test)">Открыть тестовую пару</button>
      </section>
    </template>
    <DatasetCaptureDepth v-if="inspected[0]" :control="inspected[0]" :candidate="inspected[1]"
      :detector="study?.kind === 'threshold' ? study.detector : detector" @open="emit('open', $event)" />
  </div>
</template>

<style scoped>
.research-results, .research-result { display: grid; gap: .55rem }
.research-results { margin-top: .65rem; overflow-wrap: anywhere }
.research-result { border: 1px solid var(--border); border-radius: 8px; padding: .65rem }
.research-actions { display: flex; flex-wrap: wrap; gap: .45rem }
.research-result button { justify-self: start }
</style>
