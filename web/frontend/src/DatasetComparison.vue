<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import DatasetComparisonPair from './DatasetComparisonPair.vue'
import type { ComparisonMode, DatasetJob, DatasetSource, Detector } from './datasetComparison'

const props = defineProps<{ jobs: DatasetJob[] }>()
const emit = defineEmits<{ open: [source: DatasetSource] }>()
const mode = ref<ComparisonMode>('datasets')
const detector = ref<Detector>('pst')
const heading = ref<HTMLHeadingElement>()
const jobs = computed(() => props.jobs.filter(job => job.status === 'complete' && ['dataset', 'import'].includes(job.options.mode)))
const pairs = computed(() => mode.value === 'datasets' ? ['Два датасета'] : ['Пара 1', 'Пара 2'])
onMounted(() => heading.value?.focus())
</script>

<template>
  <div class="dataset-comparison">
    <section class="panel">
      <h2 tabindex="-1" ref="heading">Сравнение отчётов датасетов</h2>
      <div class="fields">
        <label>Режим сравнения
          <select v-model="mode">
            <option value="datasets">Одна конфигурация на двух датасетах</option>
            <option value="configuration">Контроль и кандидат на каждом датасете</option>
          </select>
        </label>
        <label>Детектор сравнения
          <select v-model="detector"><option value="pst">PST</option><option value="som">SOM</option></select>
        </label>
      </div>
      <p v-if="!jobs.length" role="status">В истории пока нет готовых отчётов. Выполните оценку датасета или импортируйте JSON.</p>
    </section>
    <DatasetComparisonPair v-for="title in pairs" :key="title" :title="title" :mode="mode" :detector="detector" :jobs="jobs"
      @open="emit('open', $event)" />
  </div>
</template>

<style scoped>
.dataset-comparison { min-width: 0; display: grid; gap: var(--gap) }
</style>
