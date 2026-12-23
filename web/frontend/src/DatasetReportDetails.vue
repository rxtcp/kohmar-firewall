<script setup lang="ts">
import { computed } from 'vue'
import { comparisonReasons, type DatasetSource, type Detector } from './datasetComparison'
import { datasetName, seconds, unitName } from './datasetComparisonLabels'
import { count } from './format'

const props = defineProps<{ source: DatasetSource, detector: Detector }>()
const emit = defineEmits<{ open: [source: DatasetSource] }>()
const report = computed(() => props.source.report)
const evaluation = computed(() => report.value.detectors[props.detector])
const metadata = computed(() => report.value.metadata)
</script>

<template>
  <details class="source-details">
    <summary>Исходный отчёт</summary>
    <p><code>{{ source.path }}</code></p>
    <p>{{ datasetName(report.dataset) }} · версия {{ report.version }} · выборка {{ report.split }} · разметка {{ report.labelFormat }}</p>
    <p v-if="source.imported">Происхождение заявлено в импортированном отчёте.</p>
    <p>{{ unitName(evaluation.unit) }}</p>
    <dl class="facts">
      <div><dt>Покрытие оценок</dt><dd>{{ count(evaluation.scored) }} / {{ count(evaluation.eligible) }}</dd></div>
      <div><dt>Без оценки</dt><dd>{{ count(evaluation.eligible - evaluation.scored) }}</dd></div>
      <div><dt>Неизвестные / неприменимые</dt><dd>{{ count(evaluation.unknown) }} / {{ count(evaluation.inapplicable) }}</dd></div>
      <div><dt>Покрытие пакетов</dt><dd>{{ count(report.accepted) }} / {{ count(report.records) }}</dd></div>
      <div v-if="report.labeledPackets !== undefined">
        <dt>Размечено пакетов</dt><dd>{{ count(report.labeledPackets) }} / {{ count(report.accepted) }}</dd>
      </div>
      <div v-if="report.labeledScenarios !== undefined"><dt>Размечено сценариев</dt><dd>{{ count(report.labeledScenarios) }}</dd></div>
      <div><dt>Длительность обычного трафика</dt><dd>{{ seconds(evaluation.exposure) }}</dd></div>
      <div><dt>Тревоги на обычном трафике</dt><dd>{{ count(evaluation.benignAlerts) }}</dd></div>
      <div><dt>Захваты</dt>
        <dd v-if="metadata.status === 'verified'">{{ count(metadata.cohort.evaluated) }} / {{ count(metadata.cohort.planned) }}</dd>
        <dd v-else>{{ count(report.captures) }}</dd>
      </div>
      <div><dt>Медиана задержки</dt><dd>{{ evaluation.latency.median === undefined
        ? 'Нет измерений' : count(evaluation.latency.median.toString()) + ' нс' }}</dd></div>
    </dl>
    <dl class="confusion" aria-label="Матрица ошибок">
      <div v-for="(value, cell) in evaluation.confusion" :key="cell"><dt>{{ cell }}</dt><dd>{{ count(value) }}</dd></div>
    </dl>
    <details>
      <summary>Конфигурация · порог {{ evaluation.threshold ?? '—' }}</summary>
      <template v-if="metadata.status === 'verified'">
        <p>Ревизия {{ metadata.revision ?? 'не подтверждена' }} · версия признаков {{ metadata.featureVersion }}</p>
        <p v-if="metadata.evaluator">Отпечаток вычислителя <code>{{ metadata.evaluator }}</code></p>
        <dl class="parameters">
          <div v-for="(value, name) in metadata.parameters" :key="name"><dt>{{ name }}</dt><dd>{{ value }}</dd></div>
        </dl>
        <p>Отпечатки профиля</p>
        <ul><li v-for="(value, index) in metadata.profile" :key="index"><code>{{ value }}</code></li></ul>
      </template>
      <p v-else>{{ comparisonReasons[metadata.status] }}</p>
    </details>
    <button class="link" @click="emit('open', source)">Открыть источник</button>
  </details>
</template>

<style scoped>
.source-details { padding-top: .5rem; min-width: 0 }
.source-details > * + * { margin-top: .55rem }
.facts { grid-template-columns: repeat(auto-fit, minmax(min(100%, 145px), 1fr)); gap: .45rem; align-items: stretch }
.facts div { padding: .45rem .55rem }
.facts dt, .facts dd, .parameters dd { font-size: .86rem }
.confusion, .confusion div, .parameters div { display: flex; flex-wrap: wrap; gap: .35rem }
.confusion { gap: .35rem .85rem; padding: .4rem .55rem; background: #edf2fb; border-radius: 6px }
.confusion dd { font-size: .93rem }
.parameters { display: grid; gap: .25rem }
</style>
