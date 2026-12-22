<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { count } from '../format'
import { active, label, type Study } from './studies'
import StudyLiveChart from './StudyLiveChart.vue'

const props = defineProps<{ card: Study, connected: boolean }>()
const steps = ['Подготовка', 'Прогрев', 'Измерение', 'Завершение']
const phases: Record<string, number> = { preparing: 0, warming_up: 1, measuring: 2, draining: 3, validating: 3 }
const attempt = ref('')
const samples = ref<{ seconds: number, acknowledged: number, dropped: number }[]>([])
const events = ref<{ phase: string, seconds: number }[]>([])
const now = ref(Date.now())
const ordinal = ref<number>()
const running = computed(() => active(props.card.status))
const hasCounters = computed(() => props.card.request.level === 'transport' && props.card.request.placement !== 'in_process')
const phase = computed(() => phases[props.card.phase ?? ''] ?? -1)
const elapsed = computed(() => {
  if (!props.card.started_at) return samples.value.at(-1)?.seconds
  const end = running.value ? now.value : Date.parse(props.card.updated_at)
  return Math.max(0, (end - Date.parse(props.card.started_at)) / 1000)
})
let timer: number
onMounted(() => { timer = window.setInterval(() => { now.value = Date.now() }, 1000) })
onUnmounted(() => window.clearInterval(timer))

watch(() => props.card, card => {
  if (!card.attempt_id) return
  if (attempt.value !== card.attempt_id) {
    attempt.value = card.attempt_id
    ordinal.value = card.ordinal ?? undefined
    samples.value = []
    events.value = []
  }
  if (!card.started_at) return
  const seconds = (Date.parse(card.updated_at) - Date.parse(card.started_at)) / 1000
  if (!Number.isFinite(seconds) || seconds < 0) return
  if (card.phase && events.value.at(-1)?.phase !== card.phase)
    events.value.push({ phase: card.phase, seconds })
  if (!hasCounters.value || card.acknowledged == null || card.dropped == null) return
  const last = samples.value.at(-1)
  if (last && seconds <= last.seconds) return
  // Keep the browser memory and chart work bounded even for 72-hour studies.
  samples.value = [...samples.value.slice(-359), { seconds, acknowledged: Number(card.acknowledged), dropped: Number(card.dropped) }]
}, { immediate: true })

function clock(value: number) {
  const whole = Math.floor(value)
  const hours = Math.floor(whole / 3600)
  const parts = [Math.floor(whole / 60) % 60, whole % 60].map(part => String(part).padStart(2, '0'))
  return (hours ? hours + ':' : '') + parts.join(':')
}
</script>

<template>
  <div class="study-live">
    <section class="panel">
      <div class="panel-title">
        <h3>{{ ordinal == null ? 'Ход исследования' : `${card.attempt_id ? 'Прогон' : 'Последний наблюдаемый прогон'} ${ordinal + 1} из ${card.total}` }}</h3>
        <span v-if="running" class="muted">{{ connected ? 'События SSE' : 'Резервный опрос' }}</span>
      </div>
      <ol v-if="phase >= 0" class="steps" aria-label="Фазы прогона">
        <li v-for="(step, index) in steps" :key="step"
          :class="{ reached: index <= phase }" :aria-current="index === phase ? 'step' : undefined">
          <span aria-hidden="true">{{ index < phase ? '✓' : '' }}</span>{{ step }}
        </li>
      </ol>
      <p v-else>{{ label(card.status) }}<template v-if="running"> · Ожидаем запуск прогона</template></p>
    </section>
    <dl class="live-facts">
      <div class="panel"><dt>Прошло с начала прогона</dt><dd>{{ elapsed != null ? clock(elapsed) : '—' }}</dd></div>
      <template v-if="hasCounters">
        <div class="panel"><dt>Подтверждено в прогоне</dt><dd>{{ count(card.acknowledged ?? samples.at(-1)?.acknowledged) }}</dd></div>
        <div class="panel"><dt>Отказы очереди</dt><dd>{{ count(card.dropped ?? samples.at(-1)?.dropped) }}</dd></div>
      </template>
    </dl>
    <div class="live-grid">
      <section v-if="hasCounters" class="panel">
        <h3>Подтверждения по времени</h3>
        <p>Последние снимки текущей попытки, полученные открытой страницей.</p>
        <StudyLiveChart :samples="samples" />
      </section>
      <section class="panel">
        <h3>События</h3>
        <ul v-if="events.length">
          <li v-for="(event, i) in events" :key="i"><time>{{ clock(event.seconds) }}</time> {{ label(event.phase) }}</li>
        </ul>
        <p v-else>Нет наблюдаемых смен фаз.</p>
      </section>
    </div>
  </div>
</template>

<style scoped>
.study-live, .live-grid, .live-facts { display: grid; gap: var(--gap) }
.live-grid { grid-template-columns: minmax(0, 2.15fr) minmax(0, 1fr); align-items: start }
.live-facts { grid-template-columns: repeat(auto-fit, minmax(min(100%, 155px), 1fr)) }
dd { margin-top: .35rem; font-size: clamp(1.45rem, 3vw, 2.25rem); font-weight: 700; font-variant-numeric: tabular-nums }
.steps { display: grid; grid-template-columns: repeat(4, 1fr); padding: 0; list-style: none }
.steps li { position: relative; display: grid; justify-items: center; align-content: start; gap: .45rem; text-align: center; font-size: .85rem; color: var(--muted) }
.steps li + li { margin-top: 0 }
.steps li + li::before { content: ''; position: absolute; width: 100%; top: .86rem; right: 50%; height: 2px; background: var(--border) }
.steps li.reached::before, .steps li.reached span { background: var(--study-accent); border-color: var(--study-accent); color: white }
.steps li[aria-current] { color: var(--study-accent); font-weight: 700 }
.steps span { position: relative; z-index: 1; border-radius: 50%; width: 1.8rem; height: 1.8rem; border: 2px solid #9eabbd; background: white; display: grid; place-items: center }
ul { padding: 0; list-style: none }
li time { font-weight: 700; font-variant-numeric: tabular-nums; margin-right: .5rem }
ul li + li { margin-top: .45rem }
@media (max-width: 820px) { .live-grid { grid-template-columns: minmax(0, 1fr) } }
</style>
