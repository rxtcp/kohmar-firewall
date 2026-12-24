<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import DatasetCaptureDepth from './DatasetCaptureDepth.vue'
import DatasetComparisonChart from './DatasetComparisonChart.vue'
import DatasetMatrixCell from './DatasetMatrixCell.vue'
import DatasetResearchResults from './DatasetResearchResults.vue'
import { compareDatasets, type DatasetJob, type DatasetSource, type Detector } from './datasetComparison'
import { alertRateScale, chartPoint, datasetName, deltaText, f1Ticks, metricText } from './datasetComparisonLabels'

const props = defineProps<{ detector: Detector, jobs: DatasetJob[] }>()
const emit = defineEmits<{ open: [source: DatasetSource] }>()
type MatrixRow = { id: number, sources: Record<number, DatasetSource | undefined> }
const rows = ref<MatrixRow[]>([{ id: 1, sources: {} }])
const candidates = ref([1])
const columns = computed(() => [0, ...candidates.value])
const chartRow = ref(1)
const rowMetric = ref<'f1' | 'false_alerts_per_hour'>('f1')
const depthOpen = ref(false)
const researchOpen = ref(false)
const depthRow = ref(1)
const depthCandidate = ref(1)
const depthSources = computed(() => rows.value.find(row => row.id === depthRow.value)?.sources)
const reportA = ref('')
const reportB = ref('')
const id = useId()
let nextRow = 2
let nextCandidate = 2

function columnName(column: number) { return column === 0 ? 'Контроль' : 'Кандидат ' + column }
function reference(row: MatrixRow) { return row.sources[0] ?? Object.values(row.sources).find(Boolean) }
function rowName(row: MatrixRow) {
  const source = reference(row)
  return 'Строка ' + row.id + (source ? ' · ' + datasetName(source.report.dataset) : '')
}
function addRow() {
  const newRow = { id: nextRow++, sources: {} }
  if (!rows.value.length) chartRow.value = depthRow.value = newRow.id
  rows.value.push(newRow)
}
function removeRow(rowId: number) {
  rows.value = rows.value.filter(row => row.id !== rowId)
  if (chartRow.value === rowId) chartRow.value = rows.value[0]?.id ?? 0
  if (depthRow.value === rowId) depthRow.value = rows.value[0]?.id ?? 0
  if (reportA.value.startsWith(rowId + '/')) reportA.value = ''
  if (reportB.value.startsWith(rowId + '/')) reportB.value = ''
}
function removeCandidate(column: number) {
  candidates.value = candidates.value.filter(candidate => candidate !== column)
  for (const row of rows.value) delete row.sources[column]
  if (depthCandidate.value === column) depthCandidate.value = candidates.value[0] ?? 0
  if (reportA.value.endsWith('/' + column)) reportA.value = ''
  if (reportB.value.endsWith('/' + column)) reportB.value = ''
}

const rowPoints = computed(() => {
  const row = rows.value.find(item => item.id === chartRow.value)
  const control = row?.sources[0]
  const metric = rowMetric.value
  if (!row || !control || control.report.detectors[props.detector].metrics[metric].value == null) return []
  const points = [chartPoint(metric, 'Контроль', props.detector, control)]
  for (const column of candidates.value) {
    const source = row.sources[column]
    if (source && compareDatasets(control.report, source.report, props.detector, 'configuration')[metric].delta !== null)
      points.push(chartPoint(metric, columnName(column), props.detector, source))
  }
  return points
})
const rowScale = computed(() => rowMetric.value === 'f1' ? { maximum: 1, ticks: f1Ticks } : alertRateScale(rowPoints.value))
const chartSource = computed(() => rows.value.find(row => row.id === chartRow.value)?.sources[0])
const reports = computed(() => rows.value.flatMap(row => columns.value.flatMap(column => {
  const source = row.sources[column]
  if (!source) return []
  return [{ key: row.id + '/' + column, row: row.id, source,
    label: 'Строка ' + row.id + ' · ' + datasetName(source.report.dataset) + ' · ' + columnName(column) }]
})))
const first = computed(() => reports.value.find(report => report.key === reportA.value))
const second = computed(() => reports.value.find(report => report.key === reportB.value))
const sameRow = computed(() => first.value && second.value && first.value.row === second.value.row)
const alertComparison = computed(() => first.value && second.value && !sameRow.value
  ? compareDatasets(first.value.source.report, second.value.source.report, props.detector, 'datasets').false_alerts_per_hour
  : undefined)
const crossPoints = computed(() => [first.value, second.value].flatMap((report, index) => report
  ? [chartPoint('false_alerts_per_hour', (index === 0 ? 'A · ' : 'B · ') + datasetName(report.source.report.dataset),
    props.detector, report.source)]
  : []))
const rateScale = computed(() => alertRateScale(crossPoints.value))
</script>

<template>
  <section class="dataset-report-matrix" :aria-labelledby="id + '-title'">
    <div class="matrix-workspace" :class="{ wide: columns.length > 2 }">
    <div class="matrix-table panel">
      <div class="panel-title">
        <h3 :id="id + '-title'">Матрица отчётов</h3>
        <div class="actions">
          <button type="button" class="primary" @click="addRow">Добавить датасет</button>
          <button type="button" @click="candidates.push(nextCandidate++)">Добавить кандидата</button>
        </div>
      </div>
      <p v-if="!rows.length">Добавьте датасет и выберите контрольный отчёт.</p>
      <div v-else class="table-scroll" role="region" aria-label="Таблица матрицы" tabindex="0">
        <table :style="{ minWidth: 10 + columns.length * 14 + 'rem' }">
          <thead>
            <tr>
              <th scope="col">Датасет</th>
              <th v-for="column in columns" :key="column" scope="col">
                {{ columnName(column) }}
                <button v-if="column !== 0" type="button" class="link"
                  :aria-label="'Удалить кандидата ' + column" @click="removeCandidate(column)">Удалить</button>
              </th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in rows" :key="row.id" :aria-label="rowName(row)" :class="{ 'chart-row-selected': chartRow === row.id }">
              <th scope="row">
                <template v-if="reference(row)">
                  <strong>{{ datasetName(reference(row)!.report.dataset) }}</strong>
                  <small>Версия {{ reference(row)!.report.version }} · {{ reference(row)!.report.split }}</small>
                </template>
                <strong v-else>{{ rowName(row) }}</strong>
                <button type="button" class="link" :aria-label="'Удалить строку ' + row.id" @click="removeRow(row.id)">Удалить</button>
              </th>
              <td v-for="column in columns" :key="column" :aria-label="columnName(column)">
                <DatasetMatrixCell :label="columnName(column)" :is-control="column === 0" :source="row.sources[column]"
                  :control="row.sources[0]" :detector="detector" :jobs="jobs"
                  @change="row.sources[column] = $event" @open="emit('open', $event)" />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
    <section v-if="rows.length" class="panel matrix-plot" :aria-labelledby="id + '-quality'">
      <h3 :id="id + '-quality'">{{ rowMetric === 'f1' ? 'F1 внутри датасета' : 'Ложные тревоги внутри датасета' }}</h3>
      <p v-if="chartSource">{{ datasetName(chartSource.report.dataset) }} · {{ chartSource.report.split }}</p>
      <label>Датасет для графика
        <select v-model.number="chartRow">
          <option v-for="row in rows" :key="row.id" :value="row.id">{{ rowName(row) }}</option>
        </select>
      </label>
      <label>Метрика графика
        <select v-model="rowMetric"><option value="f1">F1</option>
          <option value="false_alerts_per_hour">Ложные тревоги/ч</option>
        </select>
      </label>
      <DatasetComparisonChart v-if="rowPoints.length" :points="rowPoints" :maximum="rowScale.maximum" :ticks="rowScale.ticks" />
      <p v-else>Выберите строку с контрольным отчётом и измеренной метрикой.</p>
      <button v-if="chartSource" class="link" @click="emit('open', chartSource)">Открыть контрольный отчёт</button>
    </section>
    </div>
    <details v-if="rows.length" class="panel" @toggle="depthOpen = ($event.currentTarget as HTMLDetailsElement).open">
      <summary>Разрезы по захватам и доверительные интервалы</summary>
      <div v-if="depthOpen" class="depth-selectors">
        <label>Строка для разрезов
          <select v-model.number="depthRow"><option v-for="row in rows" :key="row.id" :value="row.id">{{ rowName(row) }}</option></select>
        </label>
        <label>Кандидат для сравнения
          <select v-model.number="depthCandidate">
            <option :value="0">Только контроль</option>
            <option v-for="column in candidates" :key="column" :value="column">{{ columnName(column) }}</option>
          </select>
        </label>
      </div>
      <DatasetCaptureDepth v-if="depthOpen && depthSources?.[0]" :control="depthSources[0]"
        :candidate="depthCandidate ? depthSources[depthCandidate] : undefined" :detector="detector" @open="emit('open', $event)" />
      <p v-else-if="depthOpen">Выберите контрольный отчёт в этой строке.</p>
    </details>
    <details class="panel" @toggle="researchOpen = ($event.currentTarget as HTMLDetailsElement).open">
      <summary>Перенос профилей и подбор порогов</summary>
      <DatasetResearchResults v-if="researchOpen" :jobs="jobs" :detector="detector" @open="emit('open', $event)" />
    </details>
    <div v-if="rows.length" class="matrix-plots">
      <section class="panel" role="group" :aria-labelledby="id + '-rates'">
        <h3 :id="id + '-rates'">Ложные тревоги между датасетами</h3>
        <div class="rate-selectors">
          <label>Отчёт A
            <select v-model="reportA">
              <option value="">Выберите отчёт</option>
              <option v-if="reportA && !first" :value="reportA">Источник недоступен</option>
              <option v-for="report in reports" :key="report.key" :value="report.key">{{ report.label }}</option>
            </select>
          </label>
          <label>Отчёт B
            <select v-model="reportB">
              <option value="">Выберите отчёт</option>
              <option v-if="reportB && !second" :value="reportB">Источник недоступен</option>
              <option v-for="report in reports" :key="report.key" :value="report.key">{{ report.label }}</option>
            </select>
          </label>
        </div>
        <template v-if="alertComparison?.delta != null">
          <p>Разница B − A <strong>{{ deltaText('false_alerts_per_hour', alertComparison) }}</strong></p>
          <DatasetComparisonChart :points="crossPoints" :maximum="rateScale.maximum" :ticks="rateScale.ticks" />
        </template>
        <template v-else-if="first && second">
          <p class="notice">{{ sameRow ? 'Выберите отчёты из разных строк.' : deltaText('false_alerts_per_hour', alertComparison) }}</p>
          <p>A · {{ metricText('false_alerts_per_hour', detector, first.source) }} · B · {{ metricText('false_alerts_per_hour', detector, second.source) }}</p>
        </template>
        <p v-else>Выберите два отчёта из разных строк.</p>
      </section>
    </div>
  </section>
</template>

<style scoped>
.depth-selectors { display: flex; flex-wrap: wrap; gap: .65rem; margin-top: .65rem }
.dataset-report-matrix { display: grid; grid-template-columns: minmax(0, 1fr); min-width: 0; gap: var(--gap) }
.matrix-workspace { display: grid; gap: var(--gap); min-width: 0; align-items: start }
@media (min-width: 1250px) { .matrix-workspace:not(.wide) { grid-template-columns: minmax(0, 2fr) minmax(17rem, 1fr) } }
.chart-row-selected > th { background: var(--accent-soft) }
.matrix-plot { min-width: 0 }
.matrix-table { display: grid; gap: .75rem }
.matrix-table > * { margin: 0 }
.matrix-table .panel-title { gap: .55rem 1rem }
.table-scroll { overflow: auto; max-width: 100%; padding: 2px; margin-inline: -2px }
table { table-layout: fixed; width: 100% }
thead th:first-child { width: 10rem }
th, td { vertical-align: top; white-space: normal; overflow-wrap: anywhere }
thead th button { display: block; min-height: 32px; font-size: .73rem }
tbody td + td { border-inline-start: 1px solid var(--border) }
tbody th button { display: block; }
tbody th small { margin-top: .3rem; font-size: .77rem; font-weight: 400 }
.matrix-plots { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 23rem), 1fr)); gap: var(--gap) }
.matrix-plots .panel { min-width: 0; align-self: start }
.matrix-plots p strong { margin-inline-start: .4rem; color: var(--accent-strong) }
.rate-selectors { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 12rem), 1fr)); gap: .6rem }
.rate-selectors select { min-width: 0 }
</style>
