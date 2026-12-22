<script setup lang="ts">
import { computed, nextTick, ref, useId, useTemplateRef } from 'vue'
import DatasetComparisonChart from './DatasetComparisonChart.vue'
import DatasetReportPicker from './DatasetReportPicker.vue'
import Icon from './Icon.vue'
import { compareDatasets, comparisonReasons, configurationChecks, metricLabels,
  type ComparisonMode, type DatasetJob, type DatasetSource, type Detector, type MetricName } from './datasetComparison'
import { datasetName, seconds, unitName } from './datasetComparisonLabels'
import { count } from './format'

const props = defineProps<{ title: string, mode: ComparisonMode, detector: Detector, jobs: DatasetJob[], inspecting?: boolean }>()
const emit = defineEmits<{ open: [source: DatasetSource], inspect: [open: boolean] }>()
const left = ref<DatasetSource>()
const right = ref<DatasetSource>()
const candidate = useTemplateRef('candidate')
const inspectButton = useTemplateRef('inspectButton')
const inspectionHeading = useTemplateRef('inspectionHeading')
const id = useId()
const isDatasets = computed(() => props.mode === 'datasets')
const sources = computed(() => [
  { label: isDatasets.value ? 'A' : 'Контроль', source: left.value },
  { label: isDatasets.value ? 'B' : 'Кандидат', source: right.value },
])
const pairHeading = computed(() => {
  const names = sources.value.flatMap(({ source }) => source ? [datasetName(source.report.dataset)] : [])
  return [...new Set(names)].join(' / ') || props.title
})
const pairContext = computed(() => {
  const first = left.value?.report, second = right.value?.report
  const report = first ?? second
  if (!report || (first && second && first.split !== second.split)) return ''
  const unit = report.detectors[props.detector].unit
  const differentUnits = first && second && first.detectors[props.detector].unit !== second.detectors[props.detector].unit
  return 'Выборка ' + report.split + (differentUnits ? '' : ' · ' + unitName(unit))
})
const result = computed(() => left.value && right.value
  ? compareDatasets(left.value.report, right.value.report, props.detector, props.mode) : undefined)
const inspection = computed(() => {
  if (isDatasets.value || !left.value || !right.value) return undefined
  const checks = configurationChecks(left.value.report, right.value.report)
  return [
    { label: 'Датасет и выборка', value: checks.dataset },
    { label: 'Ревизия и версия признаков', value: checks.evaluator },
    { label: 'Состав захватов', value: checks.cohort },
  ]
})
const reasons = computed(() => [...new Set(Object.values(result.value ?? {}).flatMap(({ reason }) => reason ? [reason] : []))])
const canPlotRates = computed(() => isDatasets.value && result.value?.false_alerts_per_hour.delta != null)
const canPlotF1 = computed(() => !isDatasets.value && result.value?.f1.delta != null)
const deltas = computed(() => Object.values(result.value ?? {}).filter(({ delta }) => delta !== null).length)
const statusText = computed(() => deltas.value === 0 ? 'Дельты недоступны'
  : reasons.value.length ? 'Часть дельт недоступна' : 'Условия сравнения выполнены')
const sharedRefusal = computed(() => !isDatasets.value && deltas.value === 0 && reasons.value.length === 1
  ? comparisonReasons[reasons.value[0]] : '')
const sharedQualityReason = computed(() => {
  const reason = result.value?.f1.reason
  return isDatasets.value && reason && reason === result.value?.precision.reason && reason === result.value?.recall.reason
    ? comparisonReasons[reason] : ''
})
const qualityRows = computed<MetricName[]>(() => canPlotRates.value
  ? ['f1', 'precision', 'recall']
  : ['f1', 'precision', 'recall', 'false_alerts_per_hour'])

const changes = computed(() => {
  const control = left.value?.report.metadata, candidate = right.value?.report.metadata
  if (isDatasets.value || control?.status !== 'verified' || candidate?.status !== 'verified') return []
  const values = (first: Record<string, unknown>, second: Record<string, unknown>, prefix = '') =>
    [...new Set([...Object.keys(first), ...Object.keys(second)])]
      .filter(name => first[name] !== second[name])
      .map(name => prefix + name + ' · ' + (first[name] ?? '—') + ' → ' + (second[name] ?? '—'))
  const thresholds = { PST: control.thresholds.pst, SOM: control.thresholds.som }
  const compared = { PST: candidate.thresholds.pst, SOM: candidate.thresholds.som }
  const differences = [...values(thresholds, compared, 'Порог '), ...values(control.parameters, candidate.parameters)]
  if (control.profile.length !== candidate.profile.length || !control.profile.every((value, index) => value === candidate.profile[index]))
    differences.push('Отличаются отпечатки профилей.')
  return differences
})

const numeric = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 3 })
const scientific = new Intl.NumberFormat('ru-RU', { notation: 'scientific', maximumFractionDigits: 2 })
const percent = new Intl.NumberFormat('ru-RU', { style: 'percent', maximumFractionDigits: 2 })
const plural = new Intl.PluralRules('ru-RU')
const f1Ticks = [0, .25, .5, .75, 1].map(value => percent.format(value))

function number(value: number) {
  return value !== 0 && (value < .001 || value >= 1e6) ? scientific.format(value) : numeric.format(value)
}

function metricText(name: MetricName, source?: DatasetSource) {
  const metric = source?.report.detectors[props.detector].metrics[name]
  if (metric?.value === undefined) return source ? 'Поле отсутствует' : '—'
  if (metric.value === null) return name === 'false_alerts_per_hour' ? 'Нет значения: нет длительности обычных захватов'
    : 'Нет значения: нулевой знаменатель'
  return name === 'false_alerts_per_hour' ? number(metric.value) + ' тревоги/ч' : percent.format(metric.value)
}

function deltaText(name: MetricName) {
  const diff = result.value?.[name]
  if (!diff) return '—'
  if (diff.delta === null) return diff.reason ? comparisonReasons[diff.reason] : '—'
  const delta = Number(diff.delta.toFixed(3))
  const signed = (delta > 0 ? '+' : delta < 0 ? '−' : '') + number(Math.abs(delta))
  return signed + (name === 'false_alerts_per_hour' ? ' тревоги/ч' : ' п. п.')
}

function chartPoints(name: 'f1' | 'false_alerts_per_hour') {
  return sources.value.map(({ source, label }) => {
    const report = source?.report
    const evaluation = report?.detectors[props.detector]
    const details = !evaluation ? [] : name === 'f1'
      ? [unitName(evaluation.unit), 'TP · ' + count(evaluation.confusion.TP) + '   FP · ' + count(evaluation.confusion.FP) +
        '   FN · ' + count(evaluation.confusion.FN)]
      : ['Тревоги · ' + count(evaluation.benignAlerts), 'Длительность · ' + seconds(evaluation.exposure)]
    return { label: isDatasets.value && report ? datasetName(report.dataset) : label,
      value: evaluation?.metrics[name].value, text: metricText(name, source), details }
  })
}
const ratePoints = computed(() => chartPoints('false_alerts_per_hour'))
const f1Points = computed(() => chartPoints('f1'))
const rateScale = computed(() => {
  const max = Math.max(...ratePoints.value.map(point => point.value ?? 0)) || 1
  const order = 10 ** Math.floor(Math.log10(max / 4))
  const step = [1, 2, 2.5, 5, 10].map(factor => factor * order).find(value => value >= max / 4)
  const maximum = step && Number.isFinite(step * 4) ? step * 4 : max
  return { maximum, ticks: [0, .25, .5, .75, 1].map(part => number(part * maximum)) }
})

function captureCount(value?: number) {
  if (value === undefined) return 'Нет данных'
  const form: Record<string, string> = { one: 'захват', few: 'захвата', many: 'захватов' }
  return count(value) + ' ' + (form[plural.select(value)] ?? form.many)
}

async function toggleInspection() {
  const open = !props.inspecting
  emit('inspect', open)
  await nextTick()
  if (open) inspectionHeading.value?.focus()
  else inspectButton.value?.focus()
}

async function chooseCandidate() {
  emit('inspect', false)
  await nextTick()
  candidate.value?.focusJob()
}
</script>

<template>
  <section class="pair-result" :class="{ 'is-inspecting': inspecting && inspection, datasets: isDatasets }" :aria-label="title">
    <div class="pair-main">
      <div v-if="!isDatasets" class="pair-heading">
        <h3>{{ pairHeading }}</h3>
        <span v-if="result" class="comparison-status" :class="reasons.length ? 'warn' : 'good'">
          <Icon :name="reasons.length ? 'alert' : 'check'" :size="14" />{{ statusText }}
        </span>
      </div>
      <p v-if="!isDatasets && pairContext" class="pair-context">{{ pairContext }}</p>
      <div class="sources">
        <DatasetReportPicker :label="sources[0].label" side="control" :mode="mode" :detector="detector" :jobs="jobs"
          @change="left = $event" @open="emit('open', $event)" />
        <DatasetReportPicker ref="candidate" :label="sources[1].label" side="candidate" :mode="mode" :detector="detector" :jobs="jobs"
          @change="right = $event" @open="emit('open', $event)" />
      </div>
      <div v-if="canPlotRates" class="panel rates" role="group" :aria-labelledby="id + '-rates'">
        <div>
          <div class="chart-heading">
            <h3 :id="id + '-rates'">Ложные тревоги в час</h3>
            <span class="comparison-status good"><Icon name="check" :size="14" />Конфигурации совпадают</span>
          </div>
          <p>Только захваты целиком с обычным трафиком</p>
          <DatasetComparisonChart :points="ratePoints" :maximum="rateScale.maximum" :ticks="rateScale.ticks" />
        </div>
        <div class="rate-delta">
          <span>Разница B − A</span>
          <strong>{{ deltaText('false_alerts_per_hour') }}</strong>
          <span>На выбранных захватах</span>
        </div>
      </div>
      <div v-if="canPlotF1" class="f1" role="group" :aria-labelledby="id + '-f1'">
        <div class="chart-heading">
          <h4 :id="id + '-f1'">F1</h4>
          <span class="chart-delta" :class="{ higher: (result?.f1.delta ?? 0) > 0, lower: (result?.f1.delta ?? 0) < 0 }">
            {{ deltaText('f1') }}
          </span>
        </div>
        <DatasetComparisonChart :points="f1Points" :maximum="1" :ticks="f1Ticks" />
        <div class="rate-pair">
          <span>Ложные тревоги в час</span>
          <template v-if="result?.false_alerts_per_hour.delta != null">
            <strong>{{ metricText('false_alerts_per_hour', left) }} → {{ metricText('false_alerts_per_hour', right) }}</strong>
            <span class="chart-delta">{{ deltaText('false_alerts_per_hour') }}</span>
          </template>
          <p v-else>{{ deltaText('false_alerts_per_hour') }}</p>
        </div>
      </div>
      <component :is="canPlotF1 ? 'details' : 'div'" v-if="left || right" class="metric-panel" :class="{ panel: isDatasets }">
        <summary v-if="canPlotF1">Все метрики</summary>
        <p v-if="sharedRefusal" class="notice metric-refusal">{{ sharedRefusal }}</p>
        <h3 v-if="isDatasets">{{ canPlotRates ? 'Качество детектора' : 'Показатели отчётов' }}</h3>
        <h4 v-else-if="!canPlotF1">Показатели отчётов</h4>
        <div class="scroll" tabindex="0" aria-label="Таблица сравнения">
          <table>
            <thead><tr>
              <th scope="col">Метрика</th>
              <th v-for="side in sources" :key="side.label" scope="col">
                {{ side.label }}<template v-if="isDatasets && side.source"> · {{ datasetName(side.source.report.dataset) }}</template>
              </th>
              <th v-if="!sharedRefusal" scope="col">{{ isDatasets ? 'Сопоставимость' : 'Дельта' }}</th>
            </tr></thead>
            <tbody>
              <tr v-for="name in qualityRows" :key="name">
                <th scope="row">{{ metricLabels[name] }}</th>
                <td v-for="side in sources" :key="side.label">{{ metricText(name, side.source) }}</td>
                <td v-if="sharedQualityReason && name === 'f1'" rowspan="3" class="metric-note">{{ sharedQualityReason }}</td>
                <td v-else-if="!sharedRefusal && (!sharedQualityReason || name === 'false_alerts_per_hour')"
                  :class="{ 'metric-note': result?.[name].reason }">{{ deltaText(name) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </component>
      <details v-if="changes.length">
        <summary>Различия конфигураций</summary>
        <ul><li v-for="change in changes" :key="change">{{ change }}</li></ul>
      </details>
      <button v-if="inspection" ref="inspectButton" type="button" class="inspect-button"
        :aria-expanded="!!inspecting" :aria-controls="id + '-inspection'" @click="toggleInspection">
        Проверить источники <Icon name="next" :size="15" />
      </button>
    </div>
    <section v-if="inspection" v-show="inspecting" :id="id + '-inspection'" class="panel inspection"
      :aria-labelledby="id + '-inspection-title'">
      <div class="pair-heading">
        <h3 :id="id + '-inspection-title'" ref="inspectionHeading" tabindex="-1">Проверка сопоставимости</h3>
        <button type="button" class="icon" aria-label="Закрыть проверку" @click="toggleInspection"><Icon name="close" :size="16" /></button>
      </div>
      <p>{{ pairHeading }}</p>
      <ul class="checks">
        <li v-for="check in inspection" :key="check.label">
          <span class="check-label">
            <Icon :name="check.value ? 'check' : check.value === false ? 'alert' : 'help'" :size="16" />
            {{ check.label }}
          </span>
          <span class="check-result" :class="check.value ? 'good' : 'warn'">
            {{ check.value ? 'Совпадает' : check.value === false ? 'Различается' : 'Не подтверждено' }}
          </span>
        </li>
      </ul>
      <dl class="facts inspection-facts">
        <div v-for="side in sources" :key="side.label">
          <dt>{{ side.label }}</dt>
          <dd>{{ captureCount(side.source?.report.captures) }}</dd>
        </div>
      </dl>
      <ul v-if="reasons.length" class="notice">
        <li v-for="reason in reasons" :key="reason">{{ comparisonReasons[reason] }}</li>
      </ul>
      <p v-else>Дельты рассчитаны по одинаковым захватам и разметке.</p>
      <button v-if="reasons.length" type="button" class="primary" @click="chooseCandidate">Выбрать другой отчёт</button>
    </section>
  </section>
</template>

<style scoped>
.pair-result { min-width: 0 }
.pair-main { display: grid; min-width: 0; gap: .9rem; align-content: start }
.pair-result:not(.datasets) > .pair-main { border: 1px solid var(--border); border-radius: 14px; padding: 1rem; background: white; box-shadow: var(--shadow) }
.sources { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .75rem; align-items: start }
.pair-heading, .chart-heading { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .45rem .7rem }
.pair-heading h3 { font-size: 1.15rem }
.pair-context { margin-top: -.65rem }
.comparison-status { display: inline-flex; align-items: center; gap: .25rem; padding: .2rem .45rem; border-radius: 5px; font-size: .79rem; font-weight: 650 }
.rates { display: grid; grid-template-columns: minmax(0, 2.5fr) minmax(0, 1fr); gap: 1rem }
.rates .chart { margin-top: .7rem }
.rate-delta {
  display: grid; align-content: center; gap: .2rem; margin-top: 0; padding: .9rem;
  background: #eeedff; color: #3933a7; border-radius: 9px; font-size: .86rem;
}
.rate-delta strong { font-size: clamp(1.05rem, 2vw, 1.55rem); font-variant-numeric: tabular-nums }
.f1 { display: grid; gap: .6rem; padding-top: .75rem; border-top: 1px solid var(--border) }
.chart-delta { font-weight: 650; font-variant-numeric: tabular-nums }
.higher { color: #087652 }
.lower { color: #a33225 }
.rate-pair {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .3rem .6rem;
  padding: .55rem .65rem; background: #f0f3f9; border-radius: 7px; color: #354660; font-size: .83rem;
}
.metric-panel .scroll { max-width: 100%; margin-top: .55rem }
th, td { padding: .5rem; white-space: normal; overflow-wrap: anywhere }
tbody th { background: transparent }
.metric-note { color: #7d4a0f; font-size: .84rem }
.metric-refusal { margin-bottom: .65rem; padding: .5rem .65rem }
.inspect-button { justify-self: start }
.is-inspecting { grid-column: 1 / -1; display: grid; grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr); gap: var(--gap); align-items: start }
.inspection .pair-heading + p { margin-top: .2rem }
.inspection-facts { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .5rem }
.inspection-facts div { padding: .55rem .7rem }
.checks, .inspection .notice { list-style: none }
.checks { padding: 0 }
.checks li { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .4rem; border-bottom: 1px solid #e8edf4; padding-block: .6rem; margin: 0 }
.check-label { display: inline-flex; align-items: center; gap: .35rem; font-weight: 550; font-size: .9rem }
.check-result { border-radius: 5px; padding: .12rem .45rem; font-size: .81rem; font-weight: 550 }
@media (max-width: 980px) { .is-inspecting { grid-template-columns: minmax(0, 1fr) } }
@media (max-width: 570px) { .sources, .rates { grid-template-columns: minmax(0, 1fr) } }
</style>
