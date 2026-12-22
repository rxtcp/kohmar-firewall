<script setup lang="ts">
import { computed, ref } from 'vue'
import DatasetReportPicker from './DatasetReportPicker.vue'
import { compareDatasets, comparisonReasons, metricLabels,
  type ComparisonMode, type DatasetJob, type DatasetSource, type Detector } from './datasetComparison'
import { count } from './format'

const props = defineProps<{ title: string, mode: ComparisonMode, detector: Detector, jobs: DatasetJob[] }>()
const emit = defineEmits<{ open: [source: DatasetSource] }>()
const left = ref<DatasetSource>()
const right = ref<DatasetSource>()
const sources = computed(() => [
  { label: props.mode === 'datasets' ? 'A' : 'Контроль', source: left.value },
  { label: props.mode === 'datasets' ? 'B' : 'Кандидат', source: right.value },
])
const result = computed(() => left.value && right.value
  ? compareDatasets(left.value.report, right.value.report, props.detector, props.mode) : undefined)
const changes = computed(() => {
  const control = left.value?.report.metadata, candidate = right.value?.report.metadata
  if (props.mode !== 'configuration' || control?.status !== 'verified' || candidate?.status !== 'verified') return []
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
const number = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 3 })
const percent = new Intl.NumberFormat('ru-RU', { style: 'percent', maximumFractionDigits: 2 })
const datasetNames = new Map([['ciciot2023', 'CICIoT2023'], ['iot23', 'IoT-23']])
const unitNames = new Map([
  ['original scenario (any alert across capture chunks)', 'Исходный сценарий, тревога в любой его части'],
  ['uniquely matched IPv4 TCP flow (maximum score)', 'Однозначно сопоставленный IPv4 TCP-поток'],
  ['clean ADS window', 'Полностью размеченное окно ADS одного класса'],
])
type MetricName = keyof typeof metricLabels

function metricText(name: MetricName, source?: DatasetSource) {
  const metric = source?.report.detectors[props.detector].metrics[name]
  if (metric?.value === undefined) return source ? 'Поле отсутствует' : '—'
  if (metric.value === null) return name === 'false_alerts_per_hour' ? 'Нет значения: нет длительности обычных захватов'
    : 'Нет значения: нулевой знаменатель'
  return name === 'false_alerts_per_hour' ? number.format(metric.value) + ' тревоги/ч' : percent.format(metric.value)
}

function deltaText(name: MetricName) {
  const diff = result.value?.[name]
  if (!diff) return '—'
  if (diff.delta === null) return diff.reason ? comparisonReasons[diff.reason] : '—'
  const delta = Number(diff.delta.toFixed(3))
  const signed = (delta > 0 ? '+' : delta < 0 ? '−' : '') + number.format(Math.abs(delta))
  return signed + (name === 'false_alerts_per_hour' ? ' тревоги/ч' : ' п. п.')
}

function seconds(duration: bigint | undefined) {
  if (duration === undefined) return '—'
  if (duration > 0n && duration < 1_000_000_000n) return count(duration.toString()) + ' нс'
  return number.format(Number(duration) / 1e9) + ' с'
}

function unit(value: string) { return unitNames.get(value) ?? value }
</script>

<template>
  <section class="panel pair-result" :aria-label="title">
    <h3>{{ title }}</h3>
    <div class="sources">
      <DatasetReportPicker :label="sources[0].label" :jobs="jobs" @change="left = $event" @open="emit('open', $event)" />
      <DatasetReportPicker :label="sources[1].label" :jobs="jobs" @change="right = $event" @open="emit('open', $event)" />
    </div>
    <div v-if="left || right" class="scroll" tabindex="0" aria-label="Таблица сравнения">
      <table>
        <caption>{{ mode === 'datasets' ? 'Метрики и дельта B − A' : 'Метрики и дельта кандидат − контроль' }}</caption>
        <thead><tr>
          <th scope="col">Показатель</th>
          <th v-for="side in sources" :key="side.label" scope="col">
            {{ side.label }}<template v-if="side.source"> · {{ datasetNames.get(side.source.report.dataset) ?? side.source.report.dataset }}</template>
          </th>
          <th scope="col">Дельта</th>
        </tr></thead>
        <tbody>
          <tr v-for="(label, name) in metricLabels" :key="name">
            <th scope="row">{{ label }}</th>
            <td v-for="side in sources" :key="side.label">{{ metricText(name, side.source) }}</td>
            <td>{{ deltaText(name) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <details v-if="changes.length">
      <summary>Различия конфигураций</summary>
      <ul><li v-for="change in changes" :key="change">{{ change }}</li></ul>
    </details>
    <div v-if="left || right" class="sources">
      <template v-for="{ label, source } in sources" :key="label">
        <section v-if="source" class="source-context">
          <h4>{{ label }} · {{ datasetNames.get(source.report.dataset) ?? source.report.dataset }}</h4>
          <p>Версия {{ source.report.version }} · выборка {{ source.report.split }} · разметка {{ source.report.labelFormat }}</p>
          <p v-if="source.imported">Происхождение заявлено в импортированном отчёте.</p>
          <p>{{ unit(source.report.detectors[detector].unit) }}</p>
          <dl class="facts">
            <div><dt>Покрытие оценок</dt><dd>{{ count(source.report.detectors[detector].scored) }} / {{ count(source.report.detectors[detector].eligible) }}</dd></div>
            <div><dt>Без оценки</dt><dd>{{ count(source.report.detectors[detector].eligible - source.report.detectors[detector].scored) }}</dd></div>
            <div><dt>Неизвестные / неприменимые</dt><dd>{{ count(source.report.detectors[detector].unknown) }} / {{ count(source.report.detectors[detector].inapplicable) }}</dd></div>
            <div><dt>Покрытие пакетов</dt><dd>{{ count(source.report.accepted) }} / {{ count(source.report.records) }}</dd></div>
            <div v-if="source.report.labeledPackets !== undefined"><dt>Размечено пакетов</dt>
              <dd>{{ count(source.report.labeledPackets) }} / {{ count(source.report.accepted) }}</dd>
            </div>
            <div v-if="source.report.labeledScenarios !== undefined"><dt>Размечено сценариев</dt>
              <dd>{{ count(source.report.labeledScenarios) }}</dd>
            </div>
            <div><dt>Обычный трафик</dt><dd>{{ seconds(source.report.detectors[detector].exposure) }}</dd></div>
            <div><dt>Тревоги на обычном трафике</dt><dd>{{ count(source.report.detectors[detector].benignAlerts) }}</dd></div>
            <div><dt>Захваты</dt>
              <dd v-if="source.report.metadata.status === 'verified'">{{ count(source.report.metadata.cohort.evaluated) }} / {{ count(source.report.metadata.cohort.planned) }}</dd>
              <dd v-else>{{ count(source.report.captures) }}</dd>
            </div>
            <div><dt>Медиана задержки</dt><dd>{{ source.report.detectors[detector].latency.median === undefined
              ? 'Нет измерений' : count(source.report.detectors[detector].latency.median?.toString()) + ' нс' }}</dd></div>
          </dl>
          <dl class="confusion" aria-label="Матрица ошибок">
            <div v-for="(value, cell) in source.report.detectors[detector].confusion" :key="cell"><dt>{{ cell }}</dt><dd>{{ count(value) }}</dd></div>
          </dl>
          <details>
            <summary>Конфигурация · порог {{ source.report.detectors[detector].threshold ?? '—' }}</summary>
            <template v-if="source.report.metadata.status === 'verified'">
              <p>Ревизия {{ source.report.metadata.revision ?? 'не подтверждена' }} · версия признаков {{ source.report.metadata.featureVersion }}</p>
              <p v-if="source.report.metadata.evaluator">Отпечаток вычислителя <code>{{ source.report.metadata.evaluator }}</code></p>
              <dl class="configuration">
                <div v-for="(value, name) in source.report.metadata.parameters" :key="name"><dt>{{ name }}</dt><dd>{{ value }}</dd></div>
              </dl>
              <p>Отпечатки профиля</p>
              <ul><li v-for="(value, index) in source.report.metadata.profile" :key="index"><code>{{ value }}</code></li></ul>
            </template>
            <p v-else>{{ comparisonReasons[source.report.metadata.status] }}</p>
          </details>
        </section>
      </template>
    </div>
  </section>
</template>

<style scoped>
.sources { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1rem }
.source-context { border: 1px solid var(--border); border-radius: 9px; padding: .8rem; min-width: 0 }
.source-context > * + * { margin-top: .6rem }
.source-context .facts { grid-template-columns: repeat(auto-fit, minmax(min(100%, 155px), 1fr)); gap: .45rem .65rem; align-items: stretch }
.source-context .facts div { padding: .45rem .55rem }
.source-context .facts dd { font-size: .97rem }
.source-context h4, .source-context dd { overflow-wrap: anywhere }
.confusion { display: flex; flex-wrap: wrap; gap: .45rem 1rem; padding: .4rem .55rem; background: #f3f6fb; border-radius: 6px }
.confusion div { display: flex; gap: .3rem }
.configuration { display: grid; gap: .25rem }
.configuration div { display: flex; flex-wrap: wrap; gap: .3rem }
.scroll { max-width: 100%; }
caption { text-align: left; font-weight: 650; padding-block: .4rem }
td { white-space: normal; }
@media (max-width: 700px) { .sources { grid-template-columns: minmax(0, 1fr) } }
</style>
