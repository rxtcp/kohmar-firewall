<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { api, download } from '../api'
import { explain, root, type MatrixSample, type Study } from './studies'
import StudyMatrixAnalysis from './StudyMatrixAnalysis.vue'

type Difference = { path: string, control: unknown, candidate: unknown }
type Sample = MatrixSample & { report: string, repeat: number, latency: number | null }
type Result = {
  control: string, metric: string, control_conditions: unknown, control_execution_conditions: unknown[], control_runs: Sample[],
  comparisons: { candidate: string, status: string, pairs: number, differences: Difference[],
    execution_differences?: Difference[], candidate_conditions: unknown, candidate_execution_conditions: unknown[], candidate_runs: Sample[],
    control_exclusions: number, candidate_exclusions: number,
    effect?: { median: number | null, interval: { low: number, high: number } | null,
      adjusted: { low: number, high: number } | null, sufficient: boolean, missing: string[] } }[]
}

const props = defineProps<{ studies: Study[] }>()
const emit = defineEmits<{ remove: [study: Study], 'open-study': [id: string], 'open-attempt': [study: string, run: string, attempt: string] }>()
const control = ref('')
const mode = ref<'architecture' | 'single_factor'>('architecture')
const factor = ref('transport')
const payload = ref<number | ''>('')
const rate = ref<number | ''>('')
const metric = ref('rtt_p50_ns')
const metrics: Record<string, string> = {
  rtt_p50_ns: 'Медиана RTT', native_array_p50_ns: 'Медиана нативного вызова с массивом',
  codec_cpp_encode_ns: 'Кодирование C++ на объект', codec_java_encode_ns: 'Кодирование Java на объект',
}
const result = ref<Result>()
const query = ref('')
const busy = ref(false)
const error = ref('')
const heading = ref<HTMLElement>()
let generation = 0

watch(() => props.studies.map(study => study.id), ids => {
  if (!ids.includes(control.value)) control.value = ids[0] ?? ''
}, { immediate: true })
watch([() => props.studies.map(study => study.id), control, mode, factor, payload, rate, metric], () => {
  generation++
  result.value = undefined
  busy.value = false
  error.value = ''
})

function describe(study: Study) {
  return study.request.variants.map(item => item.adapter).join(' + ') + ' · ' + study.id.slice(-8)
}

function display(value: unknown) {
  if (value == null) return '—'
  return typeof value === 'object' ? JSON.stringify(value) : String(value)
}

async function compare() {
  const selection = new URLSearchParams({ control: control.value, mode: mode.value, metric: metric.value })
  for (const study of props.studies) if (study.id !== control.value) selection.append('candidate', study.id)
  if (mode.value === 'single_factor') selection.set('factor', factor.value)
  if (payload.value !== '') selection.set('payloadBytes', String(payload.value))
  if (rate.value !== '') selection.set('offeredRate', String(rate.value))
  const ticket = ++generation
  busy.value = true
  error.value = ''
  try {
    const url = root + '/comparisons?' + selection
    const report = await api<Result>(url)
    if (ticket !== generation) return
    result.value = report
    query.value = url
    await nextTick()
    if (ticket === generation) heading.value?.focus()
  } catch (reason) {
    if (ticket === generation) error.value = explain(reason)
  } finally { if (ticket === generation) busy.value = false }
}

async function save(format: 'json' | 'csv' | 'pdf') {
  try { await download(query.value + '&format=' + format, 'benchmark-comparison.' + format) }
  catch (reason) { error.value = explain(reason) }
}

function openControl(run: string, attempt: string) {
  if (result.value) emit('open-attempt', result.value.control, run, attempt)
}
</script>

<template>
  <section class="series" aria-label="Сравнение исследований">
    <h3>Сравнение исследований</h3>
    <ul class="comparison-studies">
      <li v-for="study in studies" :key="study.id">
        {{ describe(study) }}
        <button type="button" :aria-label="'Убрать исследование ' + study.id.slice(-8) + ' из сравнения'"
          @click="emit('remove', study)">Убрать</button>
      </li>
    </ul>
    <p v-if="studies.length < 2">Выберите ещё одно исследование в истории.</p>
    <form v-else class="comparison-controls" @submit.prevent="compare">
      <label>Контрольное исследование
        <select v-model="control"><option v-for="study in studies" :key="study.id" :value="study.id">{{ describe(study) }}</option></select>
      </label>
      <label>Способ сравнения
        <select v-model="mode"><option value="architecture">Архитектуры</option><option value="single_factor">Один фактор</option></select>
      </label>
      <label v-if="mode === 'single_factor'">Фактор
        <select v-model="factor">
          <option value="transport">Транспорт</option><option value="codec">Кодек</option>
          <option value="payload_bytes">Размер сообщения</option><option value="rate_per_second">Интенсивность подачи</option>
          <option value="poll_ms">Период опроса</option>
        </select>
      </label>
      <label>Размер сообщения, байт <input v-model="payload" type="number" min="1"></label>
      <label>Интенсивность подачи, событий/с <input v-model="rate" type="number" min="0"></label>
      <label>Метрика сравнения <select v-model="metric"><option v-for="(name, key) in metrics" :key="key" :value="key">{{ name }}, нс</option></select></label>
      <button type="submit" :disabled="busy">Сопоставить исследования</button>
    </form>
    <p v-if="busy" role="status">Сверка условий и расчёт…</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <template v-if="result">
      <h4 ref="heading" tabindex="-1">Результаты сравнения</h4>
      <div class="actions">
        <button type="button" @click="save('json')">Скачать JSON</button>
        <button type="button" @click="save('csv')">Скачать CSV</button>
        <button type="button" @click="save('pdf')">Скачать PDF</button>
      </div>
      <details><summary>Условия контрольного исследования</summary><pre>{{ display(result.control_conditions) }}</pre></details>
      <details v-if="result.control_execution_conditions.length"><summary>Окружение контрольных прогонов</summary>
        <pre>{{ JSON.stringify(result.control_execution_conditions, null, 2) }}</pre></details>
      <section v-for="comparison in result.comparisons" :key="comparison.candidate" class="series">
        <button type="button" @click="emit('open-study', comparison.candidate)">Открыть исследование {{ comparison.candidate.slice(-8) }}</button>
        <table class="report">
          <caption>Различия условий</caption>
          <thead><tr><th>Параметр</th><th>Контроль</th><th>Вариант</th></tr></thead>
          <tbody>
            <tr v-if="!comparison.differences.length"><td colspan="3">Условия плана совпадают.</td></tr>
            <tr v-for="difference in comparison.differences" :key="difference.path">
              <th scope="row">{{ difference.path }}</th><td>{{ display(difference.control) }}</td><td>{{ display(difference.candidate) }}</td>
            </tr>
          </tbody>
        </table>
        <table v-if="comparison.execution_differences?.length" class="report">
          <caption>Различия окружения и фактического обмена</caption>
          <thead><tr><th>Параметр</th><th>Контроль</th><th>Вариант</th></tr></thead>
          <tbody><tr v-for="(difference, index) in comparison.execution_differences" :key="difference.path + ':' + index">
            <th scope="row">{{ difference.path }}</th><td>{{ display(difference.control) }}</td><td>{{ display(difference.candidate) }}</td>
          </tr></tbody>
        </table>
        <details v-if="comparison.candidate_execution_conditions.length"><summary>Окружение прогонов варианта</summary>
          <pre>{{ JSON.stringify(comparison.candidate_execution_conditions, null, 2) }}</pre></details>
        <p v-if="comparison.status === 'empty'">Нет принятых прогонов для сравнения.</p>
        <p v-else-if="comparison.status === 'conditions_differ'">Условия различаются. Результаты представлены отдельными группами.</p>
        <p v-else-if="comparison.status === 'unpaired'">Сопоставимых пар нет.</p>
        <template v-else-if="comparison.effect">
          <p>Пар повторов: {{ comparison.pairs }}. Медиана парных разностей, нс: {{ comparison.effect.median }}.</p>
          <p v-if="comparison.effect.adjusted">95%-й интервал с поправкой на число сравнений:
            {{ comparison.effect.adjusted.low }}–{{ comparison.effect.adjusted.high }} нс.</p>
          <p v-if="!comparison.effect.sufficient">Меньше 10 пар повторов.</p>
        </template>
        <StudyMatrixAnalysis :runs="comparison.candidate_runs" :title="'Вариант ' + comparison.candidate.slice(-8)"
          @open="(run, attempt) => emit('open-attempt', comparison.candidate, run, attempt)" />
        <details v-if="comparison.candidate_runs.length || result.control_runs.length">
          <summary>Прогоны и первичные данные</summary>
          <table v-for="group in [{ id: result.control, label: 'Контроль', rows: result.control_runs },
            { id: comparison.candidate, label: 'Вариант', rows: comparison.candidate_runs }]" :key="group.id" class="report">
            <caption>{{ group.label }} · {{ group.id.slice(-8) }}</caption>
            <thead><tr><th>Повтор</th><th>{{ metrics[result.metric] }}, нс</th><th>Попытка</th></tr></thead>
            <tbody><tr v-if="!group.rows.length"><td colspan="3">Нет принятых прогонов.</td></tr>
              <tr v-for="run in group.rows" :key="run.attempt">
                <th scope="row">{{ run.repeat + 1 }}</th><td>{{ run.latency ?? '—' }}</td>
                <td><button type="button" @click="emit('open-attempt', group.id, run.run, run.attempt)">{{ run.attempt }}</button></td>
              </tr>
            </tbody>
          </table>
        </details>
      </section>
      <StudyMatrixAnalysis :runs="result.control_runs" title="Контроль" @open="openControl" />
    </template>
  </section>
</template>

<style scoped>
.comparison-controls { display: flex; flex-wrap: wrap; align-items: end; gap: .75rem; }
.comparison-controls label { display: grid; gap: .25rem; }
.comparison-controls input { width: 10rem; }
.comparison-studies li { padding-block: .2rem; }
pre, td, th { overflow-wrap: anywhere; white-space: pre-wrap; }
</style>
