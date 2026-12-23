<script setup lang="ts">
import { computed } from 'vue'
import DatasetReportDetails from './DatasetReportDetails.vue'
import DatasetReportPicker from './DatasetReportPicker.vue'
import { compareDatasets, comparisonReasons, metricLabels,
  type DatasetJob, type DatasetSource, type Detector, type MetricName, type Reason } from './datasetComparison'
import { datasetName, deltaText, metricText, unitName } from './datasetComparisonLabels'

const props = defineProps<{
  label: string, isControl: boolean, source?: DatasetSource, control?: DatasetSource, detector: Detector, jobs: DatasetJob[],
}>()
const emit = defineEmits<{ change: [source?: DatasetSource], open: [source: DatasetSource] }>()
const keys: MetricName[] = ['f1', 'precision', 'recall', 'false_alerts_per_hour']
const comparison = computed(() => !props.isControl && props.source && props.control
  ? compareDatasets(props.control.report, props.source.report, props.detector, 'configuration')
  : undefined)
const refusals = computed(() => {
  const grouped = new Map<Reason, string[]>()
  for (const key of keys) {
    const reason = comparison.value?.[key].reason
    if (!reason) continue
    const labels = grouped.get(reason) ?? []
    labels.push(metricLabels[key])
    grouped.set(reason, labels)
  }
  return [...grouped].map(([reason, labels]) => ({ message: comparisonReasons[reason], labels }))
})
</script>

<template>
  <div class="matrix-cell">
    <template v-if="source">
      <code class="artifact">{{ source.path }}</code>
      <p>{{ datasetName(source.report.dataset) }} · {{ source.report.version }} · {{ source.report.split }}</p>
      <p>{{ unitName(source.report.detectors[detector].unit) }}</p>
    </template>
    <p v-else class="empty-source">Отчёт не выбран</p>
    <details class="matrix-picker">
      <summary>Выбрать отчёт</summary>
      <DatasetReportPicker :label="label" :side="isControl ? 'control' : 'candidate'" mode="configuration"
        :detector="detector" :jobs="jobs" hide-details @change="emit('change', $event)" />
    </details>
    <template v-if="source">
      <dl class="cell-metrics">
        <div v-for="key in keys" :key="key">
          <dt>{{ metricLabels[key] }}</dt>
          <dd>{{ metricText(key, detector, source) }}</dd>
          <dd v-if="comparison && comparison[key].delta !== null" class="cell-delta">{{ deltaText(key, comparison[key]) }}</dd>
        </div>
      </dl>
      <p v-if="!isControl && !control" class="cell-reason">Дельты недоступны. Выберите контроль в этой строке.</p>
      <ul v-if="refusals.length" class="cell-refusals">
        <li v-for="refusal in refusals" :key="refusal.message">
          <strong>{{ refusal.labels.join(', ') }}</strong>
          <span>{{ refusal.message }}</span>
        </li>
      </ul>
      <DatasetReportDetails :key="source.job + '/' + source.path" :source="source" :detector="detector" @open="emit('open', $event)" />
    </template>
  </div>
</template>

<style scoped>
.matrix-cell { display: grid; align-content: start; gap: .45rem; min-width: 0 }
.matrix-cell p { font-size: .79rem }
.artifact { display: block; font-size: .85rem; font-weight: 650; color: var(--ink) }
.matrix-picker { padding: .2rem 0 0; border-top: 0 }
.matrix-picker :deep(.source) { margin-top: .5rem; padding: .45rem; gap: .4rem; }
.matrix-picker :deep(.source legend) { font-size: .75rem }
.matrix-picker :deep(.source label) { font-size: .75rem }
.cell-metrics { display: grid; gap: .3rem; padding: .45rem .55rem; background: #f3f5fa; border-radius: 7px }
.cell-metrics div { display: flex; flex-wrap: wrap; align-items: baseline; gap: .2rem .4rem }
.cell-metrics dt { flex: 1 1 5rem; font-size: .76rem }
.cell-metrics dd { font-size: .81rem; font-variant-numeric: tabular-nums }
.cell-metrics .cell-delta { color: #3933a7; text-align: end }
.cell-refusals, .cell-reason { background: #fff3de; color: #7d4a0f; padding: .4rem .55rem; border-radius: 6px }
.cell-refusals { list-style: none; font-size: .78rem }
.cell-refusals li + li { margin-top: .3rem }
.cell-refusals strong, .cell-refusals span { display: block }
</style>
