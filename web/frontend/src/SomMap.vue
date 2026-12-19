<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { Snapshot, SendCommand, Command } from './device'

const props = defineProps<{
  model?: Snapshot['som']; commands?: Record<string, Command>; ready: boolean; send: SendCommand
}>()
const selected = ref<number>()
const request = ref('')
const result = computed(() => props.commands?.[request.value]?.result)
const scale = computed(() => {
  const values = props.model?.scores ?? []
  return { min: Math.min(...values), max: Math.max(...values) }
})
function color(value: number) {
  const { min, max } = scale.value
  const ratio = (value - min) / (max - min || 1)
  return { backgroundColor: 'hsl(220 78% ' + (97 - ratio * 58) + '%)', color: ratio > .67 ? '#fff' : '#102043' }
}
function coordinates(index: number) {
  const width = props.model!.columns
  return (Math.floor(index / width) + 1) + ', ' + (index % width + 1)
}
watch(() => props.model?.version, () => {
  selected.value = undefined
  request.value = ''
})
async function inspect(index: number) {
  const width = props.model?.columns
  if (!width) return
  selected.value = index
  request.value = ''
  const id = await props.send('som_cell', { row: Math.floor(index / width), column: index % width })
  if (selected.value === index) request.value = id
}
</script>

<template>
  <section class="panel">
    <h2>Оценки ячеек</h2>
    <p v-if="!model?.scores.length">Модель недоступна.</p>
    <template v-else>
      <p>Версия {{ model.version }} · {{ model.rows }} × {{ model.columns }}. Выберите ячейку, чтобы запросить её веса у устройства.</p>
      <div class="legend">
        <span>{{ scale.min.toFixed(1) }}</span><div class="scale"></div><span>{{ scale.max.toFixed(1) }}</span>
        <span v-if="model.winner != null">Победитель в оранжевой рамке · {{ coordinates(model.winner) }}</span>
      </div>
      <div class="som-grid" :style="{ gridTemplateColumns: 'repeat(' + model.columns + ', minmax(3.2rem, 1fr))' }">
        <button v-for="(value, index) in model.scores" :key="index" :style="color(value)"
                :aria-label="'Ячейка ' + coordinates(index)" :aria-pressed="selected === index"
                :class="{ winner: model.winner === index }" :disabled="!ready" @click="inspect(index)">{{ value.toFixed(1) }}</button>
      </div>
      <div v-if="selected != null" class="inset">
        <h3>Ячейка {{ coordinates(selected) }}</h3>
        <p v-if="result?.weights">Оценка {{ result.score }}. Веса {{ result.weights.join(', ') }}</p>
        <p v-else>Результат запроса доступен в журнале команд.</p>
      </div>
    </template>
  </section>
</template>
