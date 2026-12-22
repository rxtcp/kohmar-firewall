<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, errorMessage, HttpError } from './api'
import { readDatasetReport, type DatasetJob, type DatasetSource } from './datasetComparison'
import { localTime } from './format'

const props = defineProps<{ label: string, jobs: DatasetJob[] }>()
const emit = defineEmits<{ change: [source?: DatasetSource], open: [source: DatasetSource] }>()
const selected = ref('')
const path = ref('')
const paths = ref<string[]>([])
const source = ref<DatasetSource>()
const jobError = ref('')
const reportError = ref('')
const jobLoading = ref(false)
const reportLoading = ref(false)
const job = computed(() => props.jobs.find(item => item.id === selected.value))
const available = computed(() => Boolean(job.value))

function endpoint(id: string) { return '/api/experiments/' + encodeURIComponent(id) }
function unavailable(reason: unknown) {
  if (reason instanceof HttpError && [403, 404].includes(reason.status)) return 'Задание или отчёт недоступны.'
  return errorMessage(reason)
}

watch([selected, available], async ([id, exists], _, onCleanup) => {
  const request = new AbortController()
  onCleanup(() => request.abort())
  paths.value = []
  path.value = ''
  jobError.value = ''
  jobLoading.value = false
  if (!id) return
  if (!exists) { jobError.value = 'Задание недоступно.'; return }
  jobLoading.value = true
  try {
    const data = await api<{ artifacts: { path: string, size: number }[] }>(endpoint(id), { signal: request.signal })
    request.signal.throwIfAborted()
    paths.value = data.artifacts.filter(file => file.path.endsWith('.json')).map(file => file.path)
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
    source.value = { job: id, path: name, imported, report }
    emit('change', source.value)
  } catch (reason) {
    if (!request.signal.aborted) reportError.value = unavailable(reason)
  } finally { if (!request.signal.aborted) reportLoading.value = false }
})
</script>

<template>
  <fieldset class="source">
    <legend>{{ label }}</legend>
    <label>Задание
      <select v-model="selected">
        <option value="">Выберите задание</option>
        <option v-if="selected && !available" :value="selected">Задание недоступно</option>
        <option v-for="item in jobs" :key="item.id" :value="item.id">
          {{ item.options.mode === 'import' ? 'Импорт' : item.options.dataset || 'Датасет' }} ·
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
    <button v-if="source" class="link" @click="emit('open', source)">Открыть источник</button>
  </fieldset>
</template>

<style scoped>
.source { display: grid; gap: .6rem; min-width: 0; margin: 0; padding: .8rem; border: 1px solid var(--border); border-radius: 9px }
.source legend { padding-inline: .35rem; font-weight: 650 }
.source button { justify-self: start }
</style>
