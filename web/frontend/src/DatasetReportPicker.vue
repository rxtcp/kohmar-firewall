<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, errorMessage, HttpError } from './api'
import { readDatasetReport, type DatasetJob, type DatasetSource, type Detector } from './datasetComparison'
import { datasetName, unitName } from './datasetComparisonLabels'
import DatasetReportDetails from './DatasetReportDetails.vue'
import { count, localTime } from './format'

const props = defineProps<{
  label: string, side: 'control' | 'candidate', mode: 'datasets' | 'configuration', detector: Detector, jobs: DatasetJob[],
  hideDetails?: boolean,
}>()
const emit = defineEmits<{ change: [source?: DatasetSource], open: [source: DatasetSource] }>()
const selected = ref('')
const jobSelect = ref<HTMLSelectElement>()
const path = ref('')
const paths = ref<string[]>([])
const artifacts = ref<string[]>([])
const source = ref<DatasetSource>()
const jobError = ref('')
const reportError = ref('')
const jobLoading = ref(false)
const reportLoading = ref(false)
const job = computed(() => props.jobs.find(item => item.id === selected.value))
const available = computed(() => Boolean(job.value))

defineExpose({ focusJob: () => jobSelect.value?.focus() })

function endpoint(id: string) { return '/api/experiments/' + encodeURIComponent(id) }
function unavailable(reason: unknown) {
  if (reason instanceof HttpError && [403, 404].includes(reason.status)) return 'Задание или отчёт недоступны.'
  return errorMessage(reason)
}

watch([selected, available], async ([id, exists], _, onCleanup) => {
  const request = new AbortController()
  onCleanup(() => request.abort())
  paths.value = []
  artifacts.value = []
  path.value = ''
  jobError.value = ''
  jobLoading.value = false
  if (!id) return
  if (!exists) { jobError.value = 'Задание недоступно.'; return }
  jobLoading.value = true
  try {
    const data = await api<{ artifacts: { path: string, size: number }[] }>(endpoint(id), { signal: request.signal })
    request.signal.throwIfAborted()
    artifacts.value = data.artifacts.map(file => file.path)
    paths.value = artifacts.value.filter(name => name.endsWith('.json')).filter(name => !/(?:^|\/)(?:slices|depth-study)\.json$/.test(name))
    const metrics = paths.value.filter(file => /(?:^|\/)metrics\.json$/.test(file))
    if (metrics.length === 1) path.value = metrics[0]
    else if (paths.value.length === 1) path.value = paths.value[0]
  } catch (reason) {
    if (!request.signal.aborted) jobError.value = unavailable(reason)
  } finally { if (!request.signal.aborted) jobLoading.value = false }
})

watch([selected, path], async ([id, name], _, onCleanup) => {
  const request = new AbortController()
  onCleanup(() => request.abort())
  source.value = undefined
  emit('change')
  reportError.value = ''
  reportLoading.value = false
  if (!id || !name || !paths.value.includes(name)) return
  const imported = job.value?.options.mode === 'import'
  reportLoading.value = true
  try {
    const query = new URLSearchParams({ path: name })
    const data = await api<unknown>(endpoint(id) + '/report?' + query, { signal: request.signal })
    request.signal.throwIfAborted()
    const report = readDatasetReport(data)
    const sibling = (file: string) => name.slice(0, name.lastIndexOf('/') + 1) + file
    const present = (file: string) => artifacts.value.includes(sibling(file)) ? sibling(file) : undefined
    source.value = { job: id, path: name, imported, report, slicePath: present('slices.json'), detailPath: present('details.jsonl') }
    emit('change', source.value)
  } catch (reason) {
    if (!request.signal.aborted) reportError.value = unavailable(reason)
  } finally { if (!request.signal.aborted) reportLoading.value = false }
})
</script>

<template>
  <fieldset class="source" :class="[side, mode]" :aria-label="label">
    <legend><span class="source-marker" aria-hidden="true">{{ mode === 'datasets' ? label : '' }}</span>{{ mode === 'datasets' ? 'Отчёт' : label }}</legend>
    <template v-if="source && mode === 'datasets'">
      <h3 :aria-label="label + ' · ' + datasetName(source.report.dataset)">{{ datasetName(source.report.dataset) }}</h3>
      <p>Выборка {{ source.report.split }} · версия {{ source.report.version }}</p>
    </template>
    <label>Задание
      <select v-model="selected" ref="jobSelect">
        <option value="">Выберите задание</option>
        <option v-if="selected && !available" :value="selected">Задание недоступно</option>
        <option v-for="item in jobs" :key="item.id" :value="item.id">
          {{ item.options.mode === 'import' ? 'Импорт' : datasetName(item.options.dataset || 'Датасет') }} ·
          {{ localTime(item.created_at) }} · {{ item.id.slice(-8) }}
        </option>
      </select>
    </label>
    <p v-if="jobLoading || reportLoading" role="status">Загружаем отчёт…</p>
    <p v-if="jobError || reportError" class="error" role="alert">{{ jobError || reportError }}</p>
    <p v-else-if="selected && !jobLoading && !paths.length">В задании нет JSON-отчётов.</p>
    <label v-if="paths.length">Артефакт
      <select v-model="path">
        <option value="">Выберите отчёт</option>
        <option v-for="file in paths" :key="file" :value="file">{{ file }}</option>
      </select>
    </label>
    <div v-if="source && mode === 'datasets'" class="source-unit">
      <p>{{ unitName(source.report.detectors[detector].unit) }}</p>
      <p>Оценено · {{ count(source.report.detectors[detector].scored) }}</p>
    </div>
    <DatasetReportDetails v-if="source && !hideDetails" :key="source.job + '/' + source.path" :source="source" :detector="detector"
      @open="emit('open', $event)" />
  </fieldset>
</template>

<style scoped>
.source { display: grid; align-content: start; gap: .6rem; min-width: 0; margin: 0; padding: .8rem; border: 1px solid var(--border); border-radius: 10px; background: white }
.configuration { padding: .65rem; background: #f7f9fd }
.source legend { padding-inline: .35rem; font-size: .88rem; font-weight: 650 }
.source-marker {
  display: inline-grid; vertical-align: middle; place-items: center; margin-inline-end: .4rem;
  min-width: 18px; height: 18px; border-radius: 4px; background: #ebeaff; color: #3933a7; font-size: .75rem;
}
.candidate .source-marker { background: #ddf4ef; color: #086359 }
.configuration .source-marker { min-width: 8px; height: 8px; background: var(--comparison-control) }
.configuration.candidate .source-marker { background: var(--comparison-candidate) }
.source h3 { font-size: 1.15rem }
.source h3 + p { margin-top: -.45rem }
.source-unit { display: flex; gap: .3rem .9rem; flex-wrap: wrap; border-top: 1px solid #e8edf4; padding-top: .55rem }
.source-unit p { font-size: .84rem }
</style>
