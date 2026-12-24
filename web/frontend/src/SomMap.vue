<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { commandDetail, type Snapshot, type SendCommand, type Command } from './device'

const props = defineProps<{
  model?: Snapshot['som']; commands?: Record<string, Command>; ready: boolean; send: SendCommand
  settings?: Snapshot['settings']; training?: Snapshot['training']; target?: { index: number; version: string }
}>()
defineEmits<{ record: [] }>()
const selected = ref<number>()
const request = ref('')
const grid = ref<HTMLElement>()
let generation = 0
const command = computed(() => props.commands?.[request.value])
const result = computed(() => command.value?.result)
const features = [
  ['Средняя длина', ' байт'], ['Источники', ''], ['Доля ICMP', ' %'],
  ['Доля малоактивных соединений', ' %'], ['Открытия TCP', ''], ['Доля UDP', ' %'],
  ['Короткие пакеты', ''], ['Длинные пакеты', ''], ['Частота пакетов', ' пак/с'],
]
const scale = computed(() => {
  const values = props.model?.scores ?? []
  return { min: Math.min(...values), max: Math.max(...values) }
})
function color(value: number) {
  const { min, max } = scale.value
  const ratio = (value - min) / (max - min || 1)
  const low = [235, 228, 247]
  const high = [0, 101, 87]
  const channels = low.map((channel, i) => Math.round(channel + (high[i] - channel) * ratio))
  const [red, green, blue] = channels.map(channel => {
    const linear = channel / 255
    return linear <= .04045 ? linear / 12.92 : ((linear + .055) / 1.055) ** 2.4
  })
  const luminance = .2126 * red + .7152 * green + .0722 * blue
  return { backgroundColor: `rgb(${channels.join(' ')})`, color: 1.05 / (luminance + .05) >= 4.5 ? '#fff' : '#000' }
}
function coordinates(index: number) {
  const width = props.model!.columns
  return (Math.floor(index / width) + 1) + ', ' + (index % width + 1)
}
watch(() => props.model?.version, () => {
  generation++
  selected.value = undefined
  request.value = ''
})
async function inspect(index: number) {
  const model = props.model
  if (!model?.columns || index < 0 || index >= model.scores.length) return
  const ticket = ++generation
  selected.value = index
  request.value = ''
  if (!props.ready) return
  const id = await props.send('som_cell', { row: Math.floor(index / model.columns), column: index % model.columns })
  if (ticket === generation && props.model?.version === model.version) request.value = id
}
watch(() => props.target, target => {
  if (target && target.version === props.model?.version) void inspect(target.index)
}, { immediate: true })

function move(event: KeyboardEvent, index: number) {
  const columns = props.model?.columns ?? 1
  const shifts: Record<string, number> = { ArrowUp: -columns, ArrowDown: columns, ArrowLeft: -1, ArrowRight: 1 }
  const shift = shifts[event.key]
  if (shift == null) return
  event.preventDefault()
  grid.value?.querySelector<HTMLButtonElement>(`[data-cell="${index + shift}"]`)?.focus()
}
function value(number: number) { return number.toLocaleString('ru-RU', { maximumFractionDigits: 3 }) }
</script>

<template>
  <div class="context-grid som-workspace">
    <section class="panel">
      <h2>Оценки ячеек</h2>
      <p v-if="!model?.scores.length">Модель недоступна.</p>
      <template v-else>
        <div class="panel-title">
          <p>Версия {{ model.version }} · {{ model.rows }} × {{ model.columns }}</p>
          <p v-if="model.winner != null">Победитель · {{ coordinates(model.winner) }}</p>
        </div>
        <div ref="grid" class="som-grid" role="group" aria-label="Карта SOM"
          :style="{ gridTemplateColumns: 'repeat(' + model.columns + ', minmax(2.15rem, 1fr))' }">
          <button v-for="(score, index) in model.scores" :key="index" :style="color(score)"
            :data-cell="index" :aria-label="'Ячейка ' + coordinates(index)" :aria-pressed="selected === index"
            :class="{ winner: model.winner === index }"
            @click="inspect(index)" @keydown="move($event, index)">{{ score.toFixed(1) }}</button>
        </div>
        <div class="legend"><span>Оценка</span><span>{{ scale.min.toFixed(1) }}</span><div class="scale"></div><span>{{ scale.max.toFixed(1) }}</span></div>
      </template>
    </section>
    <section v-if="model?.scores.length" class="panel" aria-label="Подробности ячейки SOM">
      <h2>{{ selected == null ? 'Ячейка SOM' : 'Ячейка ' + coordinates(selected) }}</h2>
      <template v-if="selected != null">
        <p class="cell-score">{{ value(result?.score ?? model.scores[selected]) }}</p>
        <p v-if="settings?.flow_threshold != null">Порог SOM {{ settings.flow_threshold }}</p>
        <template v-if="result?.weights">
          <h3>Веса ячейки</h3>
          <dl class="list weights">
            <div v-for="(weight, index) in result.weights" :key="index">
              <dt>{{ [8, 9].includes(result.weights.length) ? features[index]?.[0] : 'Признак ' + (index + 1) }}</dt>
              <dd>{{ value(weight) }}{{ [8, 9].includes(result.weights.length) ? features[index]?.[1] : '' }}</dd>
            </div>
          </dl>
        </template>
        <p v-else>{{ command ? commandDetail(command) || 'Результат запроса доступен в журнале команд.' :
          request ? 'Ожидаем веса от устройства.' : 'Для запроса весов нужны связь и разрешение на команды.' }}</p>
      </template>
      <p v-else>Выберите ячейку, чтобы посмотреть оценку и запросить её веса.</p>
    </section>
  </div>
  <section class="panel panel-title training-summary">
    <h2>Запись выборок</h2>
    <p>PST · {{ training == null ? 'Нет данных' : training.tcp_recording ? 'Идёт запись' : 'Не активна' }}</p>
    <p>SOM · {{ training == null ? 'Нет данных' : training.som_recording ? 'Идёт запись' : 'Не активна' }}</p>
    <p v-if="settings?.flow_window != null">Размер окна {{ settings.flow_window }}</p>
    <button class="primary" @click="$emit('record')">Открыть запись</button>
  </section>
</template>

<style scoped>
.som-grid { gap: 3px; padding: 4px; background: #f4f8f6; border-radius: 8px }
.som-grid button { border-radius: 4px; min-height: 40px }
.som-grid .winner { outline: 2px dashed #9b5800; outline-offset: -2px }
.som-grid button[aria-pressed=true] { box-shadow: inset 0 0 0 3px #132b29, inset 0 0 0 5px #fff }
.scale { background: linear-gradient(90deg, #ebe4f7, #006557) }
.cell-score { color: var(--accent-strong); font-size: 2.5rem; font-weight: 730; line-height: 1.1 }
.weights dd { font-size: .94rem }
.training-summary > * { margin: 0 }
</style>
