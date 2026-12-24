<script setup lang="ts">
import { computed, ref } from 'vue'
import { filtering, type Snapshot } from './device'
import { count } from './format'
import Icon from './Icon.vue'
import TrafficHistory from './TrafficHistory.vue'
import DetectorChart from './DetectorChart.vue'
import TrafficFlow from './TrafficFlow.vue'

const props = defineProps<{ id: string; contact?: string; online: boolean; snapshot?: Snapshot }>()
defineEmits<{ navigate: [screen: string, anchor?: string] }>()
const losses = ref<HTMLDialogElement>()
const counters = computed(() => [
  ['Ядро', props.snapshot?.kernel_losses],
  ['Пропуски в кольце', props.snapshot?.ring_losses],
  ['Очередь захвата', props.snapshot?.capture_queue_losses],
  ['Очередь оценок', props.snapshot?.score_queue_losses],
  ['События', props.snapshot?.dropped_events],
])
const lossStatus = computed(() => {
  if (counters.value.some(([, n]) => Number(n) > 0)) return 'Есть потери'
  return counters.value.every(([, n]) => n === '0') ? 'Нет потерь' : 'Нет данных'
})
const health = computed(() => [
  { icon: 'pulse', label: 'Захват', value: props.snapshot?.capture_active, yes: 'Активен', no: 'Остановлен' },
  { icon: 'filter', label: 'Фильтрация', value: filtering(props.snapshot), yes: 'Включена', no: 'Выключена' },
  { icon: 'shield', label: 'Политика', value: props.snapshot?.filter?.policy_ready, yes: 'Готова', no: 'Не готова' },
  ...([{ detector: 'pst', error: props.snapshot?.pst_error }, { detector: 'som', error: props.snapshot?.som_error }]).map(({ detector, error }) => ({
    icon: detector === 'pst' ? 'pulse' : 'som', label: detector.toUpperCase(),
    value: error ? false
      : props.snapshot?.score_samples?.some(sample => sample.detector === detector) || undefined,
    yes: 'Есть оценки', no: 'Ошибка',
  })),
])
</script>

<template>
  <div class="context-grid">
    <TrafficHistory :id="id" :snapshot="snapshot" :contact="contact" :online="online" />
    <section class="panel health">
      <h2>Компоненты</h2>
      <div v-for="row in health" :key="row.label" class="health-row">
        <Icon :name="row.icon" /> {{ row.label }}
        <span class="tag" :class="{ good: row.value, warn: row.value === false }">
          {{ row.value == null ? 'Нет данных' : row.value ? row.yes : row.no }}
        </span>
      </div>
      <button class="health-row" aria-label="Потери" @click="losses?.showModal()">
        <Icon name="loss" /> Потери
        <span :class="{ bad: lossStatus === 'Есть потери' }">{{ lossStatus }}</span><Icon name="next" :size="15" />
      </button>
      <button class="link" @click="$emit('navigate', 'components')">Диагностика компонентов <Icon name="arrow" :size="16" /></button>
    </section>
  </div>
  <TrafficFlow v-if="snapshot" :snapshot="snapshot" :online="online"
               @navigate="(screen, anchor) => $emit('navigate', screen, anchor)" />
  <slot />
  <div class="metrics">
    <article class="panel metric">
      <span class="symbol"><Icon name="capture" :size="23" /></span>
      <div>Захвачено пакетов<strong>{{ count(snapshot?.captured_packets) }}</strong></div>
    </article>
    <article class="panel metric">
      <span class="symbol teal"><Icon name="packets" :size="23" /></span>
      <div>Обработано пакетов<strong>{{ count(snapshot?.processed_packets) }}</strong></div>
    </article>
    <button class="panel metric" aria-label="Открыть журнал тревог" aria-describedby="session-alerts" @click="$emit('navigate', 'alert')">
      <span class="symbol orange"><Icon name="alert" :size="23" /></span>
      <div id="session-alerts">Тревоги за сеанс <strong>{{ count(snapshot?.alerts_total) }}</strong></div>
      <Icon name="next" :size="16" />
    </button>
    <button class="panel metric" @click="$emit('navigate', 'policy', 'automatic')">
      <span class="symbol purple"><Icon name="shield" :size="23" /></span>
      <div>Автоправила<strong>{{ count(snapshot?.automatic_rules?.length) }}</strong></div>
      <Icon name="next" :size="16" />
    </button>
  </div>
  <div id="detectors" tabindex="-1">
    <DetectorChart :samples="snapshot?.score_samples ?? []" :capture="snapshot?.capture_active" />
  </div>
  <dialog ref="losses" aria-labelledby="loss-title">
    <div class="panel-title"><h2 id="loss-title">Потери по этапам</h2>
      <button class="icon" aria-label="Закрыть" @click="losses?.close()"><Icon name="close" /></button>
    </div>
    <p>Первые три счётчика относятся к приёму пакетов. Оценки детекторов и события учитываются отдельно.</p>
    <dl class="list">
      <div v-for="[label, value] in counters" :key="label">
        <dt>{{ label }}</dt><dd :class="{ bad: Number(value) > 0 }">{{ count(value) }}</dd>
      </div>
    </dl>
  </dialog>
</template>
