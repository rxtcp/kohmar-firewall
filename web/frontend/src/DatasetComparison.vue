<script setup lang="ts">
import { computed, onMounted, ref, useId, watch } from 'vue'
import DatasetComparisonMatrix from './DatasetComparisonMatrix.vue'
import DatasetComparisonPair from './DatasetComparisonPair.vue'
import type { ComparisonMode, DatasetJob, DatasetSource, Detector } from './datasetComparison'

const props = defineProps<{ jobs: DatasetJob[]; visible: boolean }>()
const emit = defineEmits<{ open: [source: DatasetSource] }>()
const mode = ref<ComparisonMode | 'matrix'>('datasets')
const detector = defineModel<Detector>('detector', { required: true })
const heading = ref<HTMLHeadingElement>()
const jobs = computed(() => props.jobs.filter(job => job.status === 'complete' && ['dataset', 'import'].includes(job.options.mode)))
const scope = useId()
const inspectedPair = ref<string>()
const modes = { datasets: 'Два датасета', configuration: 'Контроль и кандидат', matrix: 'Матрица' } as const
const descriptions = {
  datasets: 'Одна конфигурация на разных типах трафика',
  configuration: 'Две конфигурации на каждом датасете',
  matrix: 'Контроль и несколько кандидатов на выбранных датасетах',
}
const detectors = { pst: 'PST', som: 'SOM' } as const
onMounted(() => { if (props.visible) heading.value?.focus() })
watch(() => props.visible, visible => { if (visible) heading.value?.focus() }, { flush: 'post' })
</script>

<template>
  <div class="dataset-comparison">
    <header>
      <h2 tabindex="-1" ref="heading">Сравнение отчётов</h2>
      <p>{{ descriptions[mode] }}</p>
    </header>
    <div class="comparison-toolbar">
      <div class="comparison-modes" role="radiogroup" aria-label="Режим сравнения">
        <label v-for="(label, value) in modes" :key="value">
          <input v-model="mode" type="radio" :name="scope + '-mode'" :value="value">
          <span>{{ label }}</span>
        </label>
      </div>
      <div class="detector-control">
        <span aria-hidden="true">Детектор</span>
        <div class="detector-options" role="radiogroup" aria-label="Детектор сравнения">
          <label v-for="(label, value) in detectors" :key="value">
            <input v-model="detector" type="radio" :name="scope + '-detector'" :value="value">
            <span>{{ label }}</span>
          </label>
        </div>
      </div>
    </div>
    <p v-if="!jobs.length" class="inset" role="status">
      В истории пока нет готовых отчётов. Выполните оценку датасета или импортируйте JSON.
    </p>
    <DatasetComparisonPair v-show="mode === 'datasets'" title="Два датасета" mode="datasets" :detector="detector" :jobs="jobs"
      @open="emit('open', $event)" />
    <div v-show="mode === 'configuration'" class="configuration-pairs">
      <DatasetComparisonPair v-for="title in ['Пара 1', 'Пара 2']" :key="title" :title="title" mode="configuration"
        :detector="detector" :jobs="jobs" :inspecting="inspectedPair === title"
        @inspect="inspectedPair = $event ? title : undefined" @open="emit('open', $event)" />
    </div>
    <DatasetComparisonMatrix v-show="mode === 'matrix'" :detector="detector" :jobs="jobs" @open="emit('open', $event)" />
  </div>
</template>

<style scoped>
.dataset-comparison {
  min-width: 0;
  display: grid;
  gap: var(--gap);
}
.dataset-comparison h2 { font-size: clamp(1.55rem, 3vw, 2.25rem) }
.comparison-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: .55rem 1rem;
  border-bottom: 1px solid var(--border);
}
.comparison-modes, .detector-control, .detector-options { display: flex; flex-wrap: wrap; align-items: center }
.comparison-modes { gap: .4rem 1.2rem }
.comparison-toolbar label { position: relative; cursor: pointer; display: block }
.comparison-toolbar input { position: absolute; inset: 0; width: 100%; height: 100%; margin: 0; opacity: 0; cursor: pointer }
.comparison-toolbar label span { display: block; padding: .6rem .45rem }
.comparison-toolbar input:focus-visible + span { outline: 3px solid var(--accent); outline-offset: -2px; border-radius: 4px }
.comparison-modes label span { border-bottom: 3px solid transparent }
.comparison-modes input:checked + span { border-color: var(--comparison-control); color: var(--accent-strong) }
.detector-control { gap: .6rem; color: var(--muted); font-size: .83rem; margin-block: .2rem .4rem }
.detector-options { background: var(--accent-soft); border: 1px solid #dfe5ef; border-radius: 8px; padding: 2px }
.detector-options label span { border-radius: 5px; padding: .35rem .7rem }
.detector-options input:checked + span { background: #fff; color: var(--accent-strong); box-shadow: 0 1px 3px #17243b23 }
.configuration-pairs { min-width: 0; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--gap); align-items: start }
@media (max-width: 1070px) { .configuration-pairs { grid-template-columns: minmax(0, 1fr) } }
</style>
