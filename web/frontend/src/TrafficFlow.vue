<script setup lang="ts">
import { computed, ref } from 'vue'
import { filtering, type Snapshot } from './device'
import { count } from './format'
import Icon from './Icon.vue'

const props = defineProps<{ snapshot: Snapshot; online: boolean }>()
const emit = defineEmits<{ navigate: [screen: string, anchor?: string] }>()
const selected = ref(1)
const stats = computed(() => props.snapshot.metrics?.traffic)
const speed = computed(() => (stats.value?.allowed_pps ?? 0) + (stats.value?.blocked_pps ?? 0))
const actions = [
  [['График трафика','overview','traffic-history']],
  [['Открыть правила','policy']],
  [['Статистика правил','policy']],
  [['Состояние захвата','components','capture']],
  [['Оценки PST','overview','detectors'],['Карта SOM','som']],
  [['Журнал тревог','alert'],['Временные правила','policy','automatic']],
]
function rate(value?: number) {
  return value == null ? '—' : value.toLocaleString('ru-RU', { maximumFractionDigits: 1 })
}
const animation = computed(() => ({ '--duration': Math.max(.32, 2.8 / (1 + Math.log10(1 + speed.value))) + 's' }))
const nodes = computed(() => {
  const snapshot = props.snapshot
  const filter = filtering(snapshot)
  const capture = snapshot.capture_active
  const modelError = snapshot.pst_error || snapshot.som_error
  const reactions = snapshot.settings?.tcp_rules || snapshot.settings?.flow_rules
  const off = snapshot.module_loaded === false
  return [
    { icon: 'packets', name: 'Трафик', label: stats.value?.in_pps == null ? 'IPv4' : '↓ ' + rate(stats.value.in_pps) + ' · ↑ ' + rate(stats.value.out_pps) + ' пак/с' , active: true,
      detail: 'Пакеты поступают на сетевой интерфейс. Настройки модуля определяют интерфейс и направления перехвата.' },
    { icon: 'filter', name: 'Фильтр ядра', active: !!filter,
      label: filter == null ? 'Нет данных' : filter ? 'Проверка правил' : off ? 'Выгружен' : 'Пропуск',
      detail: off ? 'Модуль ads_netfilter выгружен. Сохранённые правила останутся в базе до следующего запуска.'
        : filter == null ? 'Нет подтверждения от ядра.'
          : `Сохранённых правил в ядре по последней сверке — ${count(snapshot.policy?.confirmed?.length)}. Автоматических — ${count(snapshot.automatic_rules?.length)}. ${filter ? 'Пакеты проверяются по правилам.' : 'Правила сейчас не блокируют пакеты.'}` },
    { icon: 'arrow', name: 'Результат', active: filter != null,
      label: stats.value?.blocked_pps != null ? rate(stats.value.allowed_pps) + ' пропущено · ' + rate(stats.value.blocked_pps) + ' сброшено /с'
        : filter == null ? 'Неизвестен' : filter ? 'Пропуск / сброс' : 'Пропуск',
      detail: filter == null ? 'Состояние фильтра неизвестно.' : filter
        ? 'Ядро пропускает или отбрасывает пакет по правилам. Детекторы анализируют копию уже после решения ядра.'
        : 'Firewall пропускает трафик. На доставку могут влиять другие сетевые службы и маршрутизация.' },
    { icon: 'capture', name: 'Копия пакета', active: !!capture,
      label: capture == null ? 'Нет данных' : capture ? `${count(snapshot.captured_packets)} захвачено` : 'Отключено',
      detail: capture ? 'Модуль передаёт копии пакетов в кольцевой буфер, включая пакеты, которые он отбрасывает.'
        : 'Захват не подтверждён. Новые пакеты могут не поступать на анализ.' },
    { icon: 'som', name: 'PST и SOM', active: !!capture && !modelError,
      label: !capture ? 'Нет анализа' : modelError ? 'Ошибка модели' : `${count(snapshot.processed_packets)} обработано`,
      detail: 'Служба adsd проверяет последовательности состояний TCP с помощью PST и характеристики потоков с помощью SOM. Превышение порога вызывает тревогу.' },
    { icon: 'alert', name: 'Реакция', active: !!capture,
      label: !capture ? 'Нет анализа' : filter && reactions ? 'Тревоги и правила' : 'Тревоги',
      detail: !capture ? 'При остановленном захвате новые пакеты не вызывают тревог.' : filter && reactions
        ? 'По тревоге детектор может создать временное правило. Оно будет действовать на последующие пакеты.'
        : 'Тревоги видны в журнале. Блокировки по новым тревогам PST и SOM отключены.' },
  ]
})
</script>

<template>
  <section class="panel traffic" aria-labelledby="traffic-title">
    <div class="panel-title">
      <h2 id="traffic-title">Прохождение трафика</h2>
      <span class="muted">{{ online ? 'Выберите этап для подробностей' : 'Последний снимок' }}</span>
    </div>
    <div class="path" :style="animation" :class="{ live: online && speed > 0 }">
      <div v-for="(node, index) in nodes" :key="node.name" class="step" :class="{ active: node.active }">
        <span v-if="index" class="connector" aria-hidden="true"><Icon name="next" :size="14" /></span>
        <button :aria-pressed="selected === index" aria-controls="step-details" @click="selected = index">
          <Icon :name="node.icon" :size="21" />
          <span>{{ node.name }}<small>{{ node.label }}</small></span>
        </button>
      </div>
    </div>
    <p id="step-details" aria-live="polite"><b>{{ nodes[selected].name }}.</b> {{ nodes[selected].detail }}</p>
    <div class="actions">
      <button v-for="[label,screen,anchor] in actions[selected]" :key="label" class="link"
              @click="emit('navigate',screen,anchor)">{{ label }} <Icon name="arrow" :size="16" /></button>
    </div>
  </section>
</template>

<style scoped>
.traffic { container-type: inline-size }
.path {
  display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 30px 44px;
  padding: 18px; border-radius: 12px; background: radial-gradient(#dde5f1 .8px, transparent .9px) 0 0/14px 14px #f7f9fd;
}
.step { position: relative; --edge: #a3afbf; --tone: var(--muted) }
.active { --edge: #779ce5; --tone: var(--blue) }
.step:nth-child(n+4).active { --edge: #46ab9e; --tone: #04776a }
.step button { width: 100%; height: 100%; min-height: 70px; padding: 10px; text-align: left; gap: 11px }
.step button[aria-pressed=true] { border-color: var(--tone); box-shadow: 0 0 0 1px var(--tone) }
.step:not(.active) button { color: var(--muted); background: #f0f3f8 }
button svg { color: var(--tone) }
small { color: var(--muted); font-weight: 400; margin-top: 3px; font-size: .82rem }
.connector { position: absolute; display: flex; align-items: center; top: 50%; left: -44px; width: 44px; height: 2px; color: var(--edge); background: currentColor }
.connector svg { position: absolute; right: -3px }
.step:nth-child(4) .connector { left: 50%; top: -16px; width: 30px; transform: translateX(-50%) rotate(90deg) }
.step:not(.active) .connector { background: none; border-top: 2px dashed }
.live .active .connector::before { content: ''; width: 6px; height: 6px; position: absolute; border-radius: 50%; background: var(--tone) }
@media (prefers-reduced-motion: no-preference) {
  .live .active .connector::before { animation: packet var(--duration) linear infinite }
}
@keyframes packet { from { left: 0 } to { left: calc(100% - 6px) } }
#step-details { min-height: 1.4em }
#step-details b { color: var(--ink) }
@container (max-width: 650px) {
  .path { gap: 24px 12px; padding: 10px; grid-template-columns: repeat(2, minmax(0, 1fr)) }
  .step:first-child { grid-column: span 2 }
  .step:nth-child(3) { grid-row: 3 }
  .step:nth-child(6) { grid-column: 2 }
  .step button { flex-direction: column; text-align: center; gap: 5px; padding: 8px 3px }
  .path .step .connector { left: 50%; top: -13px; width: 24px; transform: translateX(-50%) rotate(90deg) }
}
</style>
