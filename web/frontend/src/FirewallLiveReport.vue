<script setup lang="ts">
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import { apiBytes, errorMessage } from './api'
import type { FirewallComparison, FirewallRun } from './firewallLiveReport'

const props = defineProps<{
  report: FirewallRun | FirewallComparison; jobId: string; path: string; files: { path: string; size: number }[]
}>()
const emit = defineEmits<{ view: [path: string] }>()
const run = computed(() => props.report.kind === 'firewall_live' ? props.report : undefined)
const comparison = computed(() => props.report.kind === 'firewall_live_comparison' ? props.report : undefined)
const messageId = ref(run.value?.messages[0]?.id ?? '')
const message = computed(() => run.value?.messages.find(item => item.id === messageId.value))
const evidence = ref<string>()
const heading = ref<HTMLElement>()
const error = ref('')
const loading = ref(false)
let request: AbortController | undefined

const outcomes = { delivered: 'Доставлено', blocked: 'Подтверждённая блокировка', undetermined: 'Исход не подтверждён' }
const modes = { monitoring: 'Мониторинг', fixed: 'Фиксированные правила', automatic: 'Автоматическая реакция' }
const statuses = { complete: 'Завершён', partial: 'Частичный прогон', failed: 'Ошибка прогона', interrupted: 'Прерван' }
const reasons: Record<string, string> = {
  receiver_timeout: 'Истекло время ожидания приёмника',
  receiver_failed: 'Завершился с ошибкой приёмник',
  preparation_failed: 'Приёмник не удалось запустить',
  sender_failed: 'Отправитель передал только часть трассы',
  conflicting_observation: 'Первичные записи противоречат друг другу',
  conflicting_delivery: 'Приёмник и вердикт расходятся',
  send_unconfirmed: 'Отправка не подтверждена',
  outcome_unconfirmed: 'Доказательств блокировки или доставки нет',
  unexpected_time_order: 'Временные отметки нарушают порядок событий',
  insufficient_pairs: 'Меньше 10 пригодных пар независимых групп',
  insufficient_replicates: 'Слишком мало корректных реплик',
  different_groups: 'Группы различаются',
  different_factors: 'Изменяется более одного фактора или заявленный фактор совпадает',
  different_observed_input: 'Различается фактически отправленный вход',
  different_known_ordinary: 'Известные исходы относятся к разным обычным сообщениям',
  partial_attempt: 'В паре есть незавершённый прогон',
  zero_denominator: 'Нет известного исхода для обычного трафика',
}
const lossLabels = { kernel_losses: 'Ядро', ring_skips: 'Кольцо', capture_queue_losses: 'Очередь захвата', score_queue_losses: 'Очередь оценок' }
function artifact(name: string) {
  return props.path.slice(0, props.path.lastIndexOf('/') + 1) + name
}
const source = computed(() => props.files.find(file => file.path === artifact('firewall-observations.jsonl')))
const metricsPath = computed(() => run.value?.dataset_metrics && artifact('metrics.json'))
const availableMetrics = computed(() => props.files.some(file => file.path === metricsPath.value))
const percent = (value: number | null) => value == null ? 'Нет данных' : (value * 100).toLocaleString('ru', {
  maximumFractionDigits: 2,
}) + ' %'
const format = (value: number | null) => value == null ? 'Нет данных' : value.toLocaleString('ru', { maximumFractionDigits: 3 })

function resetEvidence() {
  request?.abort()
  evidence.value = undefined
  error.value = ''
  loading.value = false
}
watch(messageId, resetEvidence)
onUnmounted(() => request?.abort())

async function openEvidence() {
  const item = message.value
  const file = source.value
  if (!item || !file || !run.value || !item.evidence.length) return
  resetEvidence()
  request = new AbortController()
  const { signal } = request
  loading.value = true
  try {
    if (file.size > 16 * 1024 * 1024) throw Error('Файл наблюдений превышает допустимый размер.')
    const path = new URLSearchParams({ path: file.path })
    const bytes = await apiBytes('/api/experiments/' + encodeURIComponent(props.jobId) + '/download?' + path, { signal })
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
    signal.throwIfAborted()
    if ([...digest].map(byte => byte.toString(16).padStart(2, '0')).join('') !== run.value.artifacts.observations.sha256)
      throw Error('Контрольная сумма файла наблюдений не совпадает с отчётом.')
    const lines = new TextDecoder().decode(bytes).split('\n')
    const records = item.evidence.map(line => JSON.parse(lines[line - 1]))
    if (records.some(record => record?.message_id !== item.id)) throw Error('Запись относится к другому сообщению.')
    evidence.value = JSON.stringify(records, null, 2)
    await nextTick()
    heading.value?.focus()
  } catch (reason) {
    if (!signal.aborted) error.value = errorMessage(reason)
  } finally {
    if (!signal.aborted) loading.value = false
  }
}
</script>

<template>
  <section v-if="run" class="stand-report" aria-label="Результат стенда Firewall">
    <h3>Результат стенда Firewall</h3>
    <div class="actions"><span class="tag">{{ run.environment.kind === 'fixture' ? 'Фикстура' : 'Отдельная ВМ' }}</span>
      <span>{{ modes[run.mode] }}</span><strong>{{ statuses[run.status] }}</strong>
    </div>
    <p>Прогон <code>{{ run.run_id }}</code> · Сборка <code>{{ run.environment.revision }}</code> · Ядро <code>{{ run.environment.kernel }}</code></p>
    <p v-if="run.retry_of">Повтор прогона <code>{{ run.retry_of }}</code></p>
    <p v-if="run.failure" class="notice">{{ reasons[run.failure] ?? run.failure }}</p>
    <p>Отправлено {{ run.totals.sent }} из {{ run.totals.planned }} сообщений.</p>
    <div v-for="(label, outcome) in outcomes" :key="outcome" class="result-bar">
      <label>{{ label }} <progress :value="run.totals[outcome]" :max="Math.max(1, run.totals.planned)" /></label>
      <strong>{{ run.totals[outcome] }}</strong>
    </div>
    <dl class="list">
      <div><dt>Ошибочные блокировки обычных сообщений</dt>
        <dd>{{ run.ordinary.blocked }} / {{ run.ordinary.known }} · {{ percent(run.metrics.ordinary_block_rate.value) }}</dd></div>
      <div><dt>Покрытие обычных сообщений известными исходами</dt>
        <dd>{{ run.ordinary.known }} / {{ run.ordinary.planned }} · {{ percent(run.metrics.ordinary_coverage.value) }}</dd></div>
      <div><dt>От тревоги до подтверждения правила, нс</dt>
        <dd>{{ format(run.metrics.rule_apply_delay.median_ns) }} · измерений {{ run.metrics.rule_apply_delay.measured }}</dd></div>
      <div><dt>Темп подачи, сообщений/с</dt><dd>{{ format(run.metrics.offer_rate.value) }}
        <span v-if="run.metrics.offer_rate.span_ns"> · период {{ run.metrics.offer_rate.span_ns }} нс</span>
      </dd></div>
      <div v-if="run.metrics.delivery_rate"><dt>Подтверждённая доставка, сообщений/с</dt>
        <dd>{{ format(run.metrics.delivery_rate.value) }}
          <span v-if="run.metrics.delivery_rate.span_ns"> · период {{ run.metrics.delivery_rate.span_ns }} нс</span>
        </dd></div>
    </dl>
    <p v-if="run.losses.value">Потери · {{ Object.entries(lossLabels).map(([key, label]) =>
      label + ' ' + (run?.losses.value?.[key] ?? '—')).join(' · ') }}
      <span v-if="run.losses.span_ns"> · период {{ run.losses.span_ns }} нс</span>
    </p>
    <p v-else>Потери · {{ run.losses.reason === 'counter_reset_or_clock' ? 'Сброс счётчиков или разные часы' : 'Нет пары снимков счётчиков' }}</p>
    <p v-if="run.ignored_old_boot || run.conflicting_observations">
      События предыдущего запуска {{ run.ignored_old_boot }} · Противоречащие записи {{ run.conflicting_observations }}.
    </p>
    <button v-if="availableMetrics && metricsPath" class="link" @click="emit('view', metricsPath)">Открыть метрики детекторов</button>
    <div v-if="run.messages.length" class="fields">
      <label>Сообщение <select v-model="messageId">
        <option v-for="item in run.messages" :key="item.id" :value="item.id">{{ item.id }} · {{ outcomes[item.outcome] }}</option>
      </select></label>
    </div>
    <template v-if="message">
      <p><strong>{{ outcomes[message.outcome] }}</strong><span v-if="message.reason"> · {{ reasons[message.reason] ?? message.reason }}</span></p>
      <p v-if="message.chain?.alert_id">
        Тревога {{ message.chain.alert_id }} · Правило {{ message.chain.rule_id ?? '—' }} ·
        {{ message.chain.applied ? 'Применение подтверждено' : 'Применение не подтверждено' }}
      </p>
      <p v-if="message.chain?.command_id">Команда <code>{{ message.chain.command_id }}</code></p>
      <button :disabled="!source || !message.evidence.length || loading" @click="openEvidence">Открыть наблюдения</button>
      <p v-if="!source">Файл первичных наблюдений отсутствует.</p>
      <p v-if="loading" role="status">Загружаем наблюдения…</p>
      <p v-if="error" role="alert" class="error">{{ error }}</p>
      <section v-if="evidence" :aria-label="'Наблюдения · ' + message.id">
        <h4 ref="heading" tabindex="-1">Наблюдения · {{ message.id }}</h4>
        <pre class="json">{{ evidence }}</pre>
      </section>
    </template>
  </section>
  <section v-else-if="comparison" class="stand-report" aria-label="Сравнение прогонов Firewall">
    <h3>Сравнение прогонов Firewall</h3>
    <p>Контроль {{ comparison.control }} · Кандидат {{ comparison.candidate }} · Фактор {{ comparison.factor }}</p>
    <template v-if="comparison.compatible && comparison.delta && comparison.interval">
      <p>Дельта ошибочных блокировок · {{ format(comparison.delta.ordinary_block_rate_pp) }} п. п.</p>
      <p v-if="comparison.interval.bounds_pp">95 % интервал · {{ comparison.interval.bounds_pp.map(format).join(' … ') }} п. п.</p>
      <p v-else>{{ reasons[comparison.interval.reason ?? ''] ?? 'Интервал недоступен' }}</p>
      <p>Независимых пар · {{ comparison.interval.pairs }}</p>
    </template>
    <p v-else class="notice">Дельта недоступна · {{ reasons[comparison.reason ?? ''] ?? comparison.reason }}</p>
  </section>
</template>

<style scoped>
.stand-report { display: grid; gap: .65rem; min-width: 0 }
.result-bar { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: end; gap: .75rem }
.result-bar label { display: grid; gap: .2rem }
.result-bar progress { width: 100%; accent-color: var(--accent, #007461) }
.json { max-height: 28rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere }
</style>
