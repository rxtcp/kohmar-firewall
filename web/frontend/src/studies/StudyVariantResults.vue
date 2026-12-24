<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api } from '../api'
import { count } from '../format'
import { active, explain, path, type Study, type VariantResult } from './studies'

const props = defineProps<{ study: Study, filter: string }>()
const emit = defineEmits<{ filter: [variant: VariantResult | undefined] }>()
const rows = ref<VariantResult[]>([])
const loading = ref(false)
const error = ref('')
const workload = ref('')
const control = ref('')
const candidate = ref('')
const sort = ref<'variant' | 'accepted' | 'p99_ns' | 'useful_rate'>('variant')
const descending = ref(false)
const number = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 3 })
const columns = [
  { id: 'variant', label: 'Вариант' }, { id: 'accepted', label: 'Принято повторов' },
  { id: 'p99_ns', label: 'Задержка p99, мс' }, { id: 'useful_rate', label: 'Сообщ./с' },
] as const
const charts = [
  { id: 'p99_ns', label: 'Задержка p99', hint: 'Меньше — лучше', unit: 'мс' },
  { id: 'useful_rate', label: 'Полезная пропускная способность', hint: 'Больше — лучше', unit: 'сообщ./с' },
] as const
const workloads = computed(() => {
  const groups = new Map<string, VariantResult[]>()
  for (const row of rows.value) {
    const key = JSON.stringify([row.bytes, row.rate, row.devices, row.rate_basis])
    const group = groups.get(key) ?? []
    group.push(row)
    groups.set(key, group)
  }
  return groups
})
const group = computed(() => [...workloads.value.get(workload.value) ?? []]
  .sort((a, b) => a.variant.adapter.localeCompare(b.variant.adapter) || a.variant.profile.localeCompare(b.variant.profile)))
const chosen = computed(() => [control.value, candidate.value].flatMap(id => group.value.filter(row => row.id === id)))
const sorted = computed(() => sort.value === 'variant' && !descending.value ? group.value : [...group.value].sort((a, b) => {
  if (sort.value === 'variant') return describe(b).localeCompare(describe(a))
  const first = a[sort.value], second = b[sort.value]
  if (first == null) return second == null ? 0 : 1
  if (second == null) return -1
  return descending.value ? second - first : first - second
}))

watch([() => props.study.id, () => props.study.accepted, () => active(props.study.status)], async ([id], _, onCleanup) => {
  const abort = new AbortController()
  onCleanup(() => abort.abort())
  loading.value = true
  error.value = ''
  try {
    const items = await api<VariantResult[]>(path(id) + '/variants', { signal: abort.signal })
    if (!abort.signal.aborted) rows.value = items
  } catch (failure) {
    if (!abort.signal.aborted) error.value = explain(failure)
  } finally {
    if (!abort.signal.aborted) loading.value = false
  }
}, { immediate: true })
watch(workloads, groups => {
  if (!groups.has(workload.value)) workload.value = groups.keys().next().value ?? ''
}, { immediate: true })
watch(group, entries => {
  if (!entries.some(row => row.id === control.value)) control.value = entries[0]?.id ?? ''
  if (candidate.value === control.value || !entries.some(row => row.id === candidate.value))
    candidate.value = entries.find(row => row.id !== control.value)?.id ?? ''
}, { immediate: true })

function describe(row: VariantResult) {
  return `${row.variant.adapter} · ${row.variant.codec} · ${row.variant.profile}`
}
function loadLabel(row: VariantResult) {
  return `${count(row.bytes)} байт · ${count(row.rate)} событий/с${row.rate_basis === 'per_device' ? ' на устройство' : ''} · устройств ${row.devices}`
}
function value(row: VariantResult, metric: typeof charts[number]['id']) {
  const data = row[metric]
  return data == null ? '—' : number.format(metric === 'p99_ns' ? data / 1e6 : data)
}
function scale(row: VariantResult, metric: typeof charts[number]['id']) {
  return (row[metric] ?? 0) / Math.max(1e-9, ...chosen.value.map(item => item[metric] ?? 0)) * 100 + '%'
}
function changeSort(column: typeof sort.value) {
  descending.value = sort.value === column ? !descending.value : column === 'accepted' || column === 'useful_rate'
  sort.value = column
}
function choose(side: 'control' | 'candidate', id: string) {
  const target = side === 'control' ? control : candidate
  const other = side === 'control' ? candidate : control
  if (id === other.value) other.value = target.value
  target.value = id
}
</script>

<template>
  <div class="variant-results">
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-else-if="loading && !rows.length" role="status">Загружаем сводку по вариантам…</p>
    <template v-if="group.length">
      <section class="panel selections" aria-label="Варианты для сравнения">
        <label v-if="workloads.size > 1">Нагрузка
          <select v-model="workload" @change="emit('filter', undefined)">
            <option v-for="[key, items] in workloads" :key="key" :value="key">{{ loadLabel(items[0]) }}</option>
          </select>
        </label>
        <p v-else>{{ loadLabel(group[0]) }}</p>
        <label>Контроль
          <select :value="control" @change="choose('control', ($event.target as HTMLSelectElement).value)">
            <option v-for="row in group" :key="row.id" :value="row.id">{{ describe(row) }}</option>
          </select>
        </label>
        <label v-if="group.length > 1">Кандидат
          <select :value="candidate" @change="choose('candidate', ($event.target as HTMLSelectElement).value)">
            <option v-for="row in group" :key="row.id" :value="row.id">{{ describe(row) }}</option>
          </select>
        </label>
      </section>
      <div class="variant-layout">
      <div class="metric-panels">
        <section v-for="metric in charts" :key="metric.id" class="panel">
          <h3>{{ metric.label }}</h3>
          <p>{{ metric.hint }}</p>
          <dl class="bars">
            <div v-for="(row, index) in chosen" :key="row.id">
              <dt>{{ row.variant.adapter }} · {{ row.variant.profile }}</dt>
              <dd>
                <span class="bar-track" aria-hidden="true"><i :class="{ candidate: index === 1 }" :style="{ width: scale(row, metric.id) }"></i></span>
                <span>{{ value(row, metric.id) }}{{ row[metric.id] == null ? '' : '\u00a0' + metric.unit }}</span>
              </dd>
            </div>
          </dl>
          <details>
            <summary>Как рассчитано</summary>
            <p v-if="metric.id === 'p99_ns'">Медиана p99 RTT по принятым повторам. В каждом повторе p99 — порог, в который уложились 99% наблюдаемых задержек.</p>
            <p v-else>Медиана полезной скорости по принятым повторам. Скорость рассчитана по уникальным подтверждениям за время измерения.</p>
          </details>
        </section>
      </div>
      <section class="panel">
        <h3>Сводка по вариантам</h3>
        <div class="table-scroll">
          <table>
            <thead><tr>
              <th v-for="column in columns" :key="column.id" scope="col"
                  :aria-sort="sort === column.id ? (descending ? 'descending' : 'ascending') : undefined">
                <button type="button" class="link" @click="changeSort(column.id)">{{ column.label }}
                  <span aria-hidden="true">{{ sort === column.id ? (descending ? '↓' : '↑') : '↕' }}</span>
                </button>
              </th>
            </tr></thead>
            <tbody><tr v-for="row in sorted" :key="row.id">
              <th scope="row"><button type="button" :aria-pressed="filter === row.id"
                :aria-label="'Показать прогоны ' + describe(row)"
                @click="emit('filter', filter === row.id ? undefined : row)">{{ describe(row) }}</button></th>
              <td>{{ row.accepted }} из {{ row.total }}</td>
              <td>{{ value(row, 'p99_ns') }}</td>
              <td>{{ value(row, 'useful_rate') }}</td>
            </tr></tbody>
          </table>
        </div>
      </section>
      </div>
    </template>
  </div>
</template>

<style scoped>
.variant-results, .metric-panels { display: grid; gap: var(--gap) }
.variant-layout { display: grid; grid-template-columns: minmax(0, 1.65fr) minmax(0, 1fr); gap: var(--gap); align-items: start }
.variant-layout > * { min-width: 0 }
.metric-panels { grid-template-columns: minmax(0, 1fr) }
.selections { display: flex; align-items: end; gap: 1rem; flex-wrap: wrap }
.selections > * { margin: 0 }
.bars { display: grid; grid-template-columns: minmax(1.75rem, 1fr) max-content; gap: .9rem .65rem }
.bars > div { display: grid; grid-column: 1 / -1; grid-template-columns: subgrid; row-gap: .25rem }
.bars dt { grid-column: 1 / -1 }
.bars dd { display: grid; grid-column: 1 / -1; grid-template-columns: subgrid; align-items: center; font-variant-numeric: tabular-nums }
.bar-track { height: 1.05rem; border-radius: 4px; background: #edf0f6 }
.bar-track i { display: block; height: 100%; border-radius: inherit; background: var(--study-accent) }
.bar-track .candidate { background: var(--study-teal) }
.table-scroll { overflow-x: auto }
th button { text-align: left }
@media (max-width: 1050px) { .variant-layout { grid-template-columns: minmax(0, 1fr) } }
</style>
