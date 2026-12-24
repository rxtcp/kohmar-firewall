<script setup lang="ts">
import FirewallLiveReport from './FirewallLiveReport.vue'
import { readFirewallReport, type FirewallComparison, type FirewallRun } from './firewallLiveReport'
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import { api, download, errorMessage } from './api'
import ScoreTimeline from './ScoreTimeline.vue'
import type { DatasetSource } from './datasetComparison'

const props = defineProps<{ jobId: string; active: boolean; files: { path: string; size: number }[]; initialReport?: string; initialDetails?: DatasetSource['detailFilters'] }>()
const error = ref('')
let selection = new AbortController()
onUnmounted(() => selection.abort())

type Report = Record<string, any>
type Row = { line: number; value: Report }
type Page = { rows: Row[]; next: number; more: boolean; skipped: number }
const chosen = ref('')
const report = ref<Report>()
const firewallReport = ref<FirewallRun | FirewallComparison>()
const run = ref<Report>()
const page = ref<Page>()
const offset = ref(0)
const history = ref<number[]>([])
const detector = ref(props.initialDetails?.detector ?? '')
const alertsOnly = ref(false)
const eofOnly = ref(false)
const cell = ref('')
const selected = ref(-1)
const sourceHeading = ref<HTMLHeadingElement>()
const reportTable = ref<HTMLTableElement>()
function returnToRow() {
  reportTable.value?.querySelector<HTMLButtonElement>('button[aria-pressed=true]')?.focus()
}
const packets = ref<Report[]>([])
const packetMessage = ref('')
const comparison = ref<Report>()
const benchmarkRuns = ref<{ name: string; report: Report }[]>([])
const comparisonPath = ref('')
const control = ref<Report>()
const comparisonControl = ref<Report>()
const compareTrials = ref<Report>()
const rates = ref('accepted_packets_per_second')
const livePhases = ['normal', 'overload', 'recovery']
const qualityDetector = ref('pst')
const artifacts = computed(() => props.files)
const dataPaths = computed(() => artifacts.value.filter(file => /\.(json|jsonl)$/.test(file.path)))
const isScores = computed(() => chosen.value.endsWith('scores.jsonl'))
const isDetails = computed(() => chosen.value.endsWith('details.jsonl'))
const liveReport = computed(() => chosen.value.endsWith('.jsonl') && !isScores.value && !isDetails.value
  && !chosen.value.endsWith('packets.jsonl') && !/(^|\/)firewall-(observations|input)\.jsonl$/.test(chosen.value))
const metrics = computed(() => report.value?.detectors?.[qualityDetector.value])
// The timeline emits a page index, so keep rows of all detectors in their original positions.
const scoreRows = computed(() => (page.value?.rows.map(row => row.value) ?? []) as InstanceType<typeof ScoreTimeline>['$props']['points'])
const metricNames: Record<string, string> = {
  precision: 'Точность', recall: 'Полнота', f1: 'F1', false_alerts_per_hour: 'Ложные тревоги в час',
}
const outcomes: Record<string, string> = {
  TP: 'Верная тревога', FP: 'Ложная тревога', FN: 'Пропуск', TN: 'Верно определена норма',
}
const trialMax = computed(() => Math.max(1, ...benchmarkRuns.value.map(trial =>
  Number(trial.report.benchmark?.[rates.value]) || 0)))
const selectedValue = computed(() => page.value?.rows[selected.value]?.value)

function endpoint(id: string, action = '') { return `/api/experiments/${id}${action}` }
function query(filename: string, fields: Record<string, string> = {}) {
  return new URLSearchParams({ path: filename, ...fields }).toString()
}
function sibling(filename: string, name: string) { return filename.replace(/[^/]+$/, name) }

async function defaultReport() {
  const names = dataPaths.value.map(file => file.path)
  const first = names.find(name => /(^|\/)firewall-live\.json$/.test(name))
    ?? names.find(name => /(^|\/)(series|metrics)\.json$/.test(name))
    ?? names.find(name => name.endsWith('scores.jsonl')) ?? names[0]
  if (first) await view(first)
}

watch([() => props.active, () => props.initialReport], ([active, initial]) => {
  if (active) return
  if (initial && chosen.value !== initial && dataPaths.value.some(file => file.path === initial)) void view(initial)
  else if (!chosen.value) void defaultReport()
}, { immediate: true })

async function read<T>(url: string): Promise<T> {
  const { signal } = selection
  const result = await api<T>(url, { signal })
  signal.throwIfAborted()
  return result
}

async function loadReport(filename: string) {
  return read<Report>(endpoint(props.jobId, `/report?${query(filename)}`))
}

async function view(filename: string) {
  selection.abort()
  selection = new AbortController()
  chosen.value = filename
  history.value = []
  comparisonPath.value = ''
  packetMessage.value = ''
  report.value = run.value = comparison.value = control.value = comparisonControl.value = compareTrials.value = undefined
  firewallReport.value = undefined
  benchmarkRuns.value = []
  page.value = undefined
  selected.value = -1
  packets.value = []
  error.value = ''
  try {
    if (filename.endsWith('.jsonl')) {
      const active = selection
      await loadPage(0)
      if (active.signal.aborted) return
      const manifest = sibling(filename, 'run.json')
      if (isScores.value && artifacts.value.some(artifact => artifact.path === manifest)) {
        run.value = await loadReport(manifest)
        if (run.value.format_version !== 1) throw new Error('Версия формата оценок не поддерживается')
      }
    } else {
      const result = await loadReport(filename)
      if (/firewall-live(-comparison)?\.json$/.test(filename) || result?.kind === 'firewall_live' ||
        result?.kind === 'firewall_live_comparison') {
        firewallReport.value = readFirewallReport(result)
        return
      }
      report.value = result
      if (filename.endsWith('run.json') && report.value.format_version !== 1)
        throw new Error('Версия формата прогона не поддерживается')
      if (filename.endsWith('series.json')) {
        const prefix = sibling(filename, '')
        const controlPath = sibling(filename, 'score/run.json')
        if (artifacts.value.some(artifact => artifact.path === controlPath)) control.value = await loadReport(controlPath)
        const repeats = artifacts.value.filter(file => file.path.startsWith(prefix) && /bench-\d+\/run\.json$/.test(file.path))
        benchmarkRuns.value = await Promise.all(repeats.map(async file => ({ name: file.path, report: await loadReport(file.path) })))
      }
    }
  } catch (reason) {
    if (reason instanceof DOMException && reason.name === 'AbortError') return
    error.value = errorMessage(reason)
  }
}

async function loadPage(next: number, extra: Record<string, string> = {}) {
  if (!chosen.value.endsWith('.jsonl')) return
  try {
    const fields: Record<string, string> = { offset: String(next), ...extra }
    if ((isScores.value || isDetails.value) && detector.value) fields.detector = detector.value
    if (isScores.value && alertsOnly.value) fields.alert = 'true'
    if (isScores.value && eofOnly.value) fields.reason = 'eof'
    if (isDetails.value && cell.value) fields.cell = cell.value
    if (isDetails.value && chosen.value === props.initialReport) {
      if (props.initialDetails?.capture_id) fields.capture_id = props.initialDetails.capture_id
      if (props.initialDetails?.unit_id) fields.unit_id = props.initialDetails.unit_id
    }
    page.value = await read<Page>(endpoint(props.jobId, `/rows?${query(chosen.value, fields)}`))
    selected.value = -1
    packets.value = []
    offset.value = next
    if (!next) history.value = []
  } catch (reason) {
    if (reason instanceof DOMException && reason.name === 'AbortError') return
    error.value = errorMessage(reason)
  }
}
watch([detector, alertsOnly, eofOnly, cell], () => { void loadPage(0) })

function nextPage() {
  if (!page.value?.more) return
  history.value.push(offset.value)
  void loadPage(page.value.next)
}
function previousPage() {
  const previous = history.value.pop()
  if (previous !== undefined) void loadPage(previous)
}

async function select(index: number) {
  selected.value = index
  void nextTick(() => sourceHeading.value?.focus())
  packets.value = []
  packetMessage.value = ''
  const observation = selectedValue.value
  if (!observation || !isScores.value) return
  const filename = sibling(chosen.value, 'packets.jsonl')
  if (!artifacts.value.some(artifact => artifact.path === filename)) {
    packetMessage.value = 'Метаданные пакетов отсутствуют. Исходные индексы доступны в оценке.'
    return
  }
  const indices: number[] = observation.packet_indices ?? [observation.packet_index]
  const job = props.jobId
  try {
    const responses = await Promise.all(indices.slice(0, 20).map(packet_index => read<Page>(endpoint(job,
      `/rows?${query(filename, { packet_index: String(packet_index), capture_id: observation.capture_id, size: '1' })}`))))
    if (selected.value !== index || job !== props.jobId) return
    packets.value = responses.flatMap(response => response.rows.map(row => row.value))
    if (indices.length > 20) packetMessage.value = 'Показаны метаданные первых 20 пакетов. Все индексы есть в оценке.'
  } catch (reason) {
    if (reason instanceof DOMException && reason.name === 'AbortError') return
    error.value = errorMessage(reason)
  }
}

async function drill(unit: Report, observation: number) {
  for (const artifact of dataPaths.value.filter(artifact => artifact.path.endsWith('scores.jsonl'))) {
    try {
      const result = await read<Page>(endpoint(props.jobId, `/rows?${query(artifact.path, {
        capture_id: unit.capture_id, detector: unit.detector, observation_id: String(observation), size: '1',
      })}`))
      if (result.rows.length) {
        await view(artifact.path)
        if (chosen.value !== artifact.path) return
        page.value = result
        await select(0)
        return
      }
    } catch (reason) {
      if (reason instanceof DOMException && reason.name === 'AbortError') return
      error.value = errorMessage(reason)
    }
  }
  error.value = 'Связанный отчёт с исходной оценкой не загружен.'
}

async function details(name: string) {
  const file = sibling(chosen.value, 'details.jsonl')
  if (!artifacts.value.some(artifact => artifact.path === file)) {
    error.value = 'В старом агрегате нет строк подробностей. Матрица и покрытие доступны.'
    return
  }
  cell.value = name
  detector.value = qualityDetector.value
  await view(file)
}

async function exportFile(filename: string) {
  try {
    await download(endpoint(props.jobId, `/download?${query(filename)}`), filename.split('/').pop()!)
  } catch (reason) {
    if (reason instanceof DOMException && reason.name === 'AbortError') return
    error.value = errorMessage(reason)
  }
}

async function compare() {
  if (!comparisonPath.value) return
  try {
    comparison.value = await loadReport(comparisonPath.value)
    const controlPath = sibling(comparisonPath.value, 'score/run.json')
    const trialPath = sibling(comparisonPath.value, 'bench-1/run.json')
    comparisonControl.value = artifacts.value.some(artifact => artifact.path === controlPath)
      ? await loadReport(controlPath) : undefined
    compareTrials.value = artifacts.value.some(artifact => artifact.path === trialPath)
      ? await loadReport(trialPath) : undefined
  } catch (reason) {
    if (reason instanceof DOMException && reason.name === 'AbortError') return
    error.value = errorMessage(reason)
  }
}
async function openCapture(captureId: string) {
  for (const artifact of dataPaths.value.filter(artifact => artifact.path.endsWith('run.json'))) {
    try {
      const manifest = await loadReport(artifact.path)
      if (manifest.mode !== 'score' || manifest.capture_id !== captureId) continue
      const scores = sibling(artifact.path, 'scores.jsonl')
      cell.value = ''
      if (dataPaths.value.some(artifact => artifact.path === scores)) await view(scores)
      else await view(artifact.path)
      return
    } catch (reason) {
      if (reason instanceof DOMException && reason.name === 'AbortError') return
      error.value = errorMessage(reason)
    }
  }
  error.value = 'Связанный каталог прогона не загружен.'
}

function compareValue(a: unknown, b: unknown): string {
  if (a === undefined || b === undefined) return 'недостаточно данных'
  return JSON.stringify(a) === JSON.stringify(b) ? 'совпадает' : 'различается'
}

function missingPhases() {
  const values = page.value?.rows.map(row => row.value).filter(row => typeof row.trial === 'number') ?? []
  return [...new Set(values.map(row => row.trial))].flatMap(trial => livePhases
    .filter(phase => !values.some(row => row.trial === trial && row.profile === phase))
    .map(phase => `${trial}/${phase}`))
}

function metric(name: string) {
  const entry = metrics.value?.[name]
  if (!entry || entry.value == null) return entry?.reason || 'Нет данных'
  return Number(entry.value).toFixed(4)
}
</script>

<template>
  <p v-if="error" role="alert" class="error">{{ error }}</p>
  <div class="fields">
    <label v-if="dataPaths.length">Просмотр отчёта
      <select :value="chosen" @change="view(($event.target as HTMLSelectElement).value)">
        <option value="" disabled>Выберите отчёт</option>
        <option v-for="file in dataPaths" :key="file.path" :value="file.path">{{ file.path }}</option>
      </select>
    </label>
  </div>
  <details v-if="artifacts.length" :open="!dataPaths.length"><summary>Файлы запуска</summary>
    <ul><li v-for="file in artifacts" :key="file.path">
      <button @click="exportFile(file.path)">Скачать {{ file.path }}</button> {{ file.size }} байт
    </li></ul>
  </details>
  <FirewallLiveReport v-if="firewallReport" :key="chosen" :report="firewallReport" :job-id="jobId"
    :path="chosen" :files="files" @view="view" />
  <template v-else-if="page">
    <p v-if="page.skipped" class="notice">Пропущенные строки на странице: {{ page.skipped }}.</p>
    <div v-if="isScores || isDetails" class="actions">
      <label>Детектор <select v-model="detector"><option value="">Все</option><option value="pst">PST</option><option value="som">SOM</option></select></label>
      <label v-if="isScores" class="inline"><input v-model="alertsOnly" type="checkbox"> Только тревоги</label>
      <label v-if="isScores" class="inline"><input v-model="eofOnly" type="checkbox"> Только EOF</label>
      <label v-if="isDetails">Ячейка матрицы <select v-model="cell"><option value="">Все</option><option v-for="key in ['TP', 'FP', 'TN', 'FN']" :key="key">{{ key }}</option></select></label>
    </div>
    <p v-if="isScores && run">SHA-256 оценок <code>{{ run.score_sha256 }}</code></p>
    <ScoreTimeline v-if="isScores && scoreRows.length" :points="scoreRows" :first="run?.first_ns" :last="run?.last_ns"
                   :selected="selected" @select="select" />
    <p v-if="!page.rows.length">На этой странице нет записей.</p>
    <template v-if="liveReport">
      <p>Граница задержки указывается в каждой распознанной фазе.</p>
      <p v-if="missingPhases().length">Фазы без строк на странице: {{ missingPhases().join(', ') }}.</p>
    </template>
    <div class="scroll"><table v-if="page.rows.length" ref="reportTable">
      <thead><tr><th>Строка</th><th v-if="isScores || isDetails">Детектор</th><th v-if="isScores">Время, нс</th>
        <th v-if="isScores">Оценка / порог</th><th v-if="isDetails">Единица / исход</th>
        <template v-if="liveReport"><th>Фаза / повтор</th><th>Подано / захвачено / обработано / оценено</th>
          <th>Потери ядра / кольца / захвата / оценок</th><th>Задержка</th></template><th>Исходная запись</th></tr></thead>
      <tbody><tr v-for="(row, index) in page.rows" :key="row.line">
        <td>{{ row.line }}</td><td v-if="isScores || isDetails">{{ row.value.detector }}</td>
        <td v-if="isScores">{{ row.value.timestamp_ns ?? row.value.closed_ns }}</td>
        <td v-if="isScores">{{ row.value.score }} / {{ row.value.threshold }} {{ row.value.alert ? 'Тревога' : '' }} {{ row.value.reason }}</td>
        <td v-if="isDetails">{{ row.value.unit_id }} · {{ row.value.cell || row.value.reason }}</td>
        <template v-if="liveReport">
          <td>{{ row.value.profile ?? row.value.phase ?? '—' }} / {{ row.value.trial ?? row.value.repeat ?? '—' }}</td>
          <td>{{ [row.value.sent, row.value.captured, row.value.processed, row.value.scores].map(v => v ?? '—').join(' / ') }}</td>
          <td>{{ [row.value.kernel_losses, row.value.ring_skips, row.value.capture_queue_losses, row.value.score_queue_losses].map(v => v ?? '—').join(' / ') }}</td>
          <td>{{ row.value.delivery_latency ? JSON.stringify(row.value.delivery_latency) : 'Нет измерений' }}</td>
        </template>
        <td><button :aria-pressed="selected === index" @click="select(index)">
          {{ isScores ? `Оценка ${row.value.observation_id}` : `Строка ${row.line}` }}
        </button></td>
      </tr></tbody>
    </table></div>
    <div class="actions">
      <button :disabled="!history.length" @click="previousPage">Предыдущая страница</button>
      <button :disabled="!page.more" @click="nextPage">Следующая страница</button>
    </div>
    <div v-if="selectedValue" class="inset">
      <div class="panel-title">
        <h3 ref="sourceHeading" tabindex="-1">{{ isScores ? `Исходная оценка ${selectedValue.observation_id}` : 'Исходная запись' }}</h3>
        <button @click="returnToRow">К строке {{ page.rows[selected].line }}</button>
      </div>
      <pre>{{ JSON.stringify(selectedValue, null, 2) }}</pre>
      <button v-for="observation in selectedValue.observation_ids ?? []" :key="observation"
              @click="drill(selectedValue, observation)">К оценке {{ observation }}</button>
      <button v-for="captureId in selectedValue.captures ?? (isDetails && selectedValue.capture_id ? [selectedValue.capture_id] : [])"
              :key="captureId" @click="openCapture(captureId)">К захвату {{ captureId }}</button>
      <p v-if="packetMessage">{{ packetMessage }}</p>
      <div v-if="packets.length"><h4>Метаданные пакетов</h4><pre>{{ JSON.stringify(packets, null, 2) }}</pre></div>
    </div>
  </template>
  <template v-if="metrics">
    <label>Детектор отчёта <select v-model="qualityDetector"><option value="pst">PST</option><option value="som">SOM</option></select></label>
    <p>{{ metrics.unit ?? 'Единица не указана' }} · порог {{ metrics.threshold ?? '—' }}</p>
    <p>Покрытие разметки {{ metrics.scored ?? '—' }} / {{ metrics.eligible ?? '—' }}. Неизвестные {{ metrics.unknown ?? '—' }}, неприменимые {{ metrics.inapplicable ?? '—' }}.</p>
    <p>Покрытие пакетов {{ report?.input?.accepted ?? '—' }} / {{ report?.input?.records ?? '—' }}.</p>
    <dl class="facts"><div v-for="(label, key) in metricNames" :key="key"><dt>{{ label }}</dt><dd>{{ metric(key) }}</dd></div></dl>
    <template v-if="metrics.confusion">
      <h3>Матрица ошибок</h3>
      <p>Выберите исход, чтобы открыть соответствующие строки разметки.</p>
      <div class="matrix">
        <button v-for="(label, name) in outcomes" :key="name" :class="name.startsWith('T') ? 'good' : 'warn'"
                @click="details(name)">
          <strong>{{ name }} {{ metrics.confusion[name] ?? '—' }}</strong>{{ label }}
        </button>
      </div>
    </template>
    <p>Медиана задержки, нс · {{ metrics.latency?.median_ns ?? metrics.latency?.reason ?? '—' }}. Измерений {{ metrics.latency?.measured ?? '—' }}.</p>
    <details><summary>Сопоставление разметки и исходные метрики</summary><pre>{{ JSON.stringify(report, null, 2) }}</pre></details>
  </template>
  <template v-else-if="report">
    <div v-if="chosen.endsWith('series.json')" class="series">
      <h3>Файловая серия</h3>
      <p>Повторы {{ report.trials }} · SHA-256 <code>{{ report.score_sha256 }}</code></p>
      <label>Скорость серии <select v-model="rates">
        <option value="accepted_packets_per_second">Принятые пакеты/с</option>
        <option value="record_packets_per_second">Прочитанные записи/с</option>
      </select></label>
      <p v-if="report[rates]">Медиана {{ Number(report[rates].median).toFixed(2) }},
        диапазон {{ Number(report[rates].min).toFixed(2) }}–{{ Number(report[rates].max).toFixed(2) }}.</p>
      <p v-if="!benchmarkRuns.length">Есть агрегат серии. Файлы отдельных повторов отсутствуют.</p>
      <ul v-else class="list"><li v-for="trial in benchmarkRuns" :key="trial.name">
        <div class="trial">{{ trial.name }} · {{ Number(trial.report.benchmark?.[rates]).toFixed(2) }} /с
          <progress :max="trialMax" :value="trial.report.benchmark?.[rates]" :aria-label="trial.name"></progress>
        </div>
        <span class="tag" :class="trial.report.score_sha256 === report.score_sha256 ? 'good' : 'warn'">
          {{ trial.report.score_sha256 === report.score_sha256 ? 'SHA-256 совпадает' : 'SHA-256 различается' }}
        </span>
        <button @click="view(trial.name)">Детали повтора</button>
      </li></ul>
      <label v-if="dataPaths.filter(f => f.path.endsWith('series.json')).length > 1">Сравнить с серией
        <select v-model="comparisonPath" @change="compare"><option value="">Выберите</option>
          <option v-for="file in dataPaths.filter(f => f.path.endsWith('series.json') && f.path !== chosen)" :key="file.path">{{ file.path }}</option>
        </select>
      </label>
      <ul v-if="comparison">
        <li v-for="key in ['input', 'revision', 'conditions', 'counts', 'cache', 'score_sha256']" :key="key">
          {{ key }} · {{ compareValue(report[key], comparison[key]) }}
        </li>
        <li>Профиль · {{ compareValue(control?.inputs?.profile?.map((file: Report) => file.sha256),
          comparisonControl?.inputs?.profile?.map((file: Report) => file.sha256)) }}</li>
        <li>Идентификатор захвата · {{ compareValue(control?.capture_id, comparisonControl?.capture_id) }}</li>
        <li>Измеряемый цикл · {{ compareValue(benchmarkRuns[0]?.report.benchmark?.measurement, compareTrials?.benchmark?.measurement) }}</li>
      </ul>
    </div>
    <details :open="!chosen.endsWith('series.json')">
      <summary>Исходный отчёт</summary>
      <pre>{{ JSON.stringify(report, null, 2) }}</pre>
    </details>
  </template>
</template>
