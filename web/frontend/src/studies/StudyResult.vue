<script setup lang="ts">
import { ref } from 'vue'
import CodecResult from './CodecResult.vue'
import NativeResult from './NativeResult.vue'
import StudyObservations from './StudyObservations.vue'
import { download } from '../api'
import { count } from '../format'
import { explain, label, pageSize, path, type Run } from './studies'

const props = defineProps<{ id: string, runs: Run[], total: number, offset: number }>()
defineEmits<{ page: [offset: number] }>()
const error = ref('')
function describeRun(run: Run) {
  const variant = run.parameters?.variants[0]
  const workload = run.parameters?.workload
  return [`Прогон ${run.ordinal + 1}`, variant?.adapter, variant?.profile,
    workload && `${workload.payload_bytes[0]} байт`, `повтор ${run.repeat_index + 1}`].filter(Boolean).join(' · ')
}
// A codec study fits on one page. Count only selected runs of this format and size.
function accepted(run: Run) {
  return props.runs.filter(other => other.variant_id === run.variant_id &&
    other.attempts?.some(attempt => attempt.selected && attempt.validity === 'valid')).length
}
async function save(file: { id: string, name: string }) {
  error.value = ''
  try {
    await download(path(props.id) + '/artifacts/' + file.id, file.name.replace('/', '-'))
  } catch (reason) { error.value = explain(reason) }
}
</script>

<template>
  <div class="series">
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <div class="actions" v-if="total > pageSize">
      <button :disabled="!offset" @click="$emit('page', offset - pageSize)">Предыдущие прогоны</button>
      <span>{{ offset + 1 }}–{{ offset + runs.length }} из {{ total }}</span>
      <button :disabled="offset + pageSize >= total" @click="$emit('page', offset + pageSize)">Следующие прогоны</button>
    </div>
    <details v-for="run in runs" :key="run.id" :id="'run-' + run.id" class="panel" :open="total === 1">
      <summary>{{ describeRun(run) }}</summary>
      <section class="series" :aria-label="'Прогон ' + (run.ordinal + 1)">
      <p v-if="run.parameters?.level === 'codec'">{{ run.parameters.variants[0].adapter }} · {{ run.parameters.workload.corpus }} ·
        {{ run.parameters.workload.payload_bytes[0] }} байт · повтор {{ run.repeat_index + 1 }}.
        Независимых повторов принято {{ accepted(run) }} из {{ run.parameters.repetitions }}.</p>
      <p v-else-if="run.parameters">{{ run.parameters.variants[0].adapter }} ·
        {{ run.parameters.placement === 'in_process' ? 'Java → библиотека C++' : run.parameters.workload.direction === 'java_to_cpp' ? 'Java → C++' : 'C++ → Java' }} ·
        {{ run.parameters.placement === 'in_process' ? 'одна JVM' : run.parameters.placement === 'two_hosts' ? 'два узла' : 'один хост' }} · {{ run.parameters.variants[0].profile }} · {{ run.parameters.workload.payload_bytes[0] }} байт ·
        {{ run.parameters.workload.rate_per_second[0] }} событий/с · повтор {{ run.repeat_index + 1 }}</p>
      <p v-if="!run.attempts?.length">Ожидает запуска</p>
      <div class="series" v-for="attempt in run.attempts" :key="attempt.id" :id="'attempt-' + attempt.id" tabindex="-1">
        <p>Попытка {{ attempt.id }} · {{ attempt.selected ? 'Выбрана · ' : '' }}{{ label(attempt.phase) }} · {{ label(attempt.validity) }}
          <span v-if="attempt.reason"> · {{ attempt.reason }} · {{ label(attempt.last_phase ?? attempt.phase) }}</span>
        </p>
        <template v-if="attempt.metrics">
          <CodecResult v-if="attempt.metrics.level === 'codec'" :report="attempt.metrics.report" />
          <NativeResult v-else-if="attempt.metrics.level === 'native'" :report="attempt.metrics.report" />
          <template v-else>
            <p v-if="run.parameters.variants[0].adapter === 'T06'">UDS · Protobuf · локальные полномочия</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T07'">mmap · Protobuf · две очереди по 8 слотов</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T12'">UDS · JSON · локальные полномочия</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T13'">gRPC через UDS · HTTP/2 с mTLS · Protobuf</p>
            <p v-else-if="attempt.metrics.long_poll">HTTPS Long Polling с mTLS · JSON</p>
            <p v-else-if="attempt.metrics.sse">SSE и HTTPS REST с mTLS · JSON</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T16'">TCP с mTLS · Protobuf · 4 байта длины</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T19'">QUIC · TLS 1.3 с взаимной аутентификацией · Protobuf</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T18'">ZeroMQ ROUTER/DEALER · CURVE · Protobuf</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T17'">gRPC Unary с mTLS · Protobuf · {{ run.parameters.variants[0].profile === 'unary-cold' ? 'новый канал на вызов' : 'один канал на серию' }}</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T20'">RabbitMQ · AMQP 0-9-1 · постоянные очереди · Protobuf</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T22'">{{ run.parameters.variants[0].profile === 'nats-jetstream' ? 'JetStream' : 'NATS Core' }} · Protobuf</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T21'">Kafka · один раздел на поток · Protobuf</p>
            <p v-else-if="attempt.metrics.broker">MQTT 3.1.1 · Protobuf · Mosquitto {{ attempt.metrics.broker.version }} · QoS {{ attempt.metrics.broker.qos }}</p>
            <p v-else><template v-if="attempt.metrics.poll_ms">Период {{ attempt.metrics.poll_ms }} мс · HTTPS</template>
              <template v-else-if="run.parameters.variants[0].adapter === 'T05'">gRPC · HTTP/2</template>
              <template v-else>WSS · без опроса</template> с mTLS · {{ run.parameters.variants[0].codec }}.</p>
            <dl class="facts">
              <div><dt>Запланировано</dt><dd>{{ count(attempt.metrics.report.planned) }}</dd></div>
              <div><dt>Принято в очередь</dt><dd>{{ count(attempt.metrics.report.submitted) }}</dd></div>
              <div><dt>Доставлено уникальных</dt><dd>{{ count(attempt.metrics.report.delivered) }}</dd></div>
              <div><dt>Подтверждено</dt><dd>{{ count(attempt.metrics.report.acknowledged) }}</dd></div>
              <div v-if="run.parameters.level === 'transport' && run.parameters.scenario?.id === 'S04'">
                <dt>Выполнено команд</dt><dd>{{ count(attempt.metrics.commands) }}</dd>
              </div>
              <div><dt>Отказы очереди</dt><dd>{{ count(attempt.metrics.report.unsent) }}</dd></div>
              <div><dt>Повторы</dt><dd>{{ count(attempt.metrics.report.duplicates) }}</dd></div>
              <div v-if="attempt.metrics.queue_peak != null"><dt>Максимум очереди</dt><dd>{{ attempt.metrics.queue_peak }} / 512</dd></div>
              <div><dt>Медиана RTT, нс</dt><dd>{{ count(attempt.metrics.report.rtt.p50 ?? undefined) }}</dd></div>
              <div><dt>p95 RTT, нс</dt><dd>{{ count(attempt.metrics.report.rtt.p95 ?? undefined) }}</dd></div>
              <div><dt>p99 RTT, нс</dt><dd>{{ count(attempt.metrics.report.rtt.p99 ?? undefined) }}</dd></div>
            </dl>
            <dl v-if="attempt.metrics.long_poll && run.parameters.level === 'transport' && run.parameters.workload.direction === 'java_to_cpp'"
                class="facts" aria-label="Ожидание команд">
              <div><dt>Предел ожидания, мс</dt><dd>{{ count(attempt.metrics.long_poll.hold_ms) }}</dd></div>
              <div><dt>Ожидания до появления команды</dt><dd>{{ count(attempt.metrics.long_poll.command_waits) }}</dd></div>
              <div><dt>Запросы без команды по истечении срока</dt><dd>{{ count(attempt.metrics.long_poll.empty_timeouts) }}</dd></div>
            </dl>
            <dl v-if="attempt.metrics.sse && attempt.metrics.sse.published" class="facts" aria-label="Уведомления SSE">
              <div><dt>Прочитано уведомлений SSE</dt><dd>{{ count(attempt.metrics.sse.observed) }}</dd></div>
              <div><dt>Повторы уведомлений SSE</dt><dd>{{ count(attempt.metrics.sse.repeats) }}</dd></div>
              <div><dt>Результаты через HTTPS REST</dt><dd>{{ count(attempt.metrics.sse.results) }}</dd></div>
            </dl>
            <dl v-if="attempt.metrics.quic" class="facts" aria-label="Сессия QUIC">
              <div><dt>Установка сессии, нс</dt><dd>{{ count(attempt.metrics.quic.initial_ns ?? undefined) }}</dd></div>
              <div><dt>Возобновление сессии, нс</dt><dd>{{ count(attempt.metrics.quic.resumption_ns ?? undefined) }}</dd></div>
              <div><dt>Медиана обмена телеметрии, нс</dt><dd>{{ count(attempt.metrics.quic.steady.telemetry.p50 ?? undefined) }}</dd></div>
              <div><dt>Медиана обмена командами, нс</dt><dd>{{ count(attempt.metrics.quic.steady.commands.p50 ?? undefined) }}</dd></div>
            </dl>
            <dl v-if="attempt.metrics.idle" class="facts" aria-label="Простой">
              <div><dt>Фоновые обмены</dt><dd>{{ count(attempt.metrics.idle.background_exchanges) }}</dd></div>
              <div><dt>Пробуждения цикла обмена</dt><dd>{{ count(attempt.metrics.idle.exchange_wakeups) }}</dd></div>
              <div><dt>Байты запросов</dt><dd>{{ count(attempt.metrics.idle.request_bytes) }}</dd></div>
              <div><dt>Байты ответов</dt><dd>{{ count(attempt.metrics.idle.response_bytes) }}</dd></div>
              <template v-for="(node, role) in attempt.metrics.idle.nodes" :key="role">
                <div><dt>{{ role === 'cpp' ? 'C++' : 'Java' }} · CPU, нс</dt><dd>{{ count(node.cpu_ns) }}</dd></div>
                <div><dt>{{ role === 'cpp' ? 'C++' : 'Java' }} · пиковый RSS, байт</dt><dd>{{ count(node.rss_peak_bytes) }}</dd></div>
                <div><dt>{{ role === 'cpp' ? 'C++' : 'Java' }} · добровольные переключения</dt><dd>{{ count(node.voluntary_switches) }}</dd></div>
              </template>
            </dl>
            <template v-if="attempt.metrics.burst">
              <p>Пиковая глубина очереди {{ count(attempt.metrics.queue_peak) }}. К концу прогона {{ count(attempt.metrics.burst.final_queue_depth) }}.</p>
              <table>
                <caption>Фазы потока тревог</caption>
                <thead><tr><th>Фаза</th><th>Запланировано</th><th>Принято в очередь</th><th>Подтверждено</th><th>Отказ очереди</th></tr></thead>
                <tbody>
                  <tr v-for="(phase, index) in attempt.metrics.burst.phases" :key="phase.name">
                    <th scope="row">{{ ['Старт', 'Всплеск', 'Восстановление'][index] }}</th>
                    <td>{{ count(phase.planned) }}</td><td>{{ count(phase.submitted) }}</td>
                    <td>{{ count(phase.acknowledged) }}</td><td>{{ count(phase.rejected) }}</td>
                  </tr>
                </tbody>
              </table>
            </template>
            <template v-if="attempt.metrics.mixed">
              <dl class="facts" aria-label="Срочная команда">
                <div><dt>Ожидание выдачи, нс</dt><dd>{{ count(attempt.metrics.mixed.urgent.wait_ns) }}</dd></div>
                <div><dt>От выдачи до результата, нс</dt><dd>{{ count(attempt.metrics.mixed.urgent.result_ns) }}</dd></div>
                <div><dt>Равномерность доставки по Джейну</dt><dd>{{ count(attempt.metrics.mixed.fairness ?? undefined) }}</dd></div>
              </dl>
              <table>
                <caption>Доставка по потокам</caption>
                <thead><tr><th>Поток</th><th>Запланировано</th><th>Доставлено</th><th>Потери</th></tr></thead>
                <tbody>
                  <tr v-for="(row, key) in attempt.metrics.mixed.streams" :key="key">
                    <th scope="row">{{ key === 'snapshot' ? 'Снимки' : 'Тревоги' }}</th>
                    <td>{{ count(row.planned) }}</td><td>{{ count(row.delivered) }}</td><td>{{ count(row.missing) }}</td>
                  </tr>
                </tbody>
              </table>
            </template>
            <dl v-if="attempt.metrics.network" class="facts" aria-label="Сетевые условия">
              <div><dt>Плановое начало, нс</dt><dd>{{ count(attempt.metrics.network.planned_start_ns) }}</dd></div>
              <div><dt>Фактическое начало, нс</dt><dd>{{ count(attempt.metrics.network.actual_start_ns) }}</dd></div>
              <div><dt>Длительность воздействия, нс</dt><dd>{{ count(attempt.metrics.network.duration_ns) }}</dd></div>
              <div><dt>Пакеты с воздействием</dt><dd>{{ count(attempt.metrics.network.packets) }}</dd></div>
              <div><dt>Пакеты, отброшенные в сети</dt><dd>{{ count(attempt.metrics.network.dropped) }}</dd></div>
              <div><dt>До первого подтверждения после восстановления, нс</dt><dd>{{ count(attempt.metrics.network.recovery_ns) }}</dd></div>
            </dl>
            <template v-if="attempt.metrics.scale">
              <dl class="facts" aria-label="Масштаб">
                <div><dt>Логические источники</dt><dd>{{ count(attempt.metrics.scale.logical_sources) }}</dd></div>
                <div><dt>Источники с доставленными событиями</dt><dd>{{ count(attempt.metrics.scale.observed_sources) }}</dd></div>
                <div><dt>Общая заданная скорость, событий/с</dt><dd>{{ count(attempt.metrics.scale.offered_rate) }}</dd></div>
                <div v-if="attempt.metrics.scale.endpoints !== null"><dt>TCP-соединения</dt><dd>{{ count(attempt.metrics.scale.endpoints) }}</dd></div>
                <div><dt>CPU генератора, нс</dt><dd>{{ count(attempt.metrics.scale.generator.cpu_ns) }}</dd></div>
                <div><dt>Пиковый RSS генератора, байт</dt><dd>{{ count(attempt.metrics.scale.generator.rss_peak_bytes) }}</dd></div>
              </dl>
              <table class="report" aria-label="Источники с наибольшими потерями и задержками">
                <thead><tr><th>Источник</th><th>Доставлено</th><th>Пропущено</th><th>p95 от задания, нс</th></tr></thead>
                <tbody>
                  <tr v-for="row in attempt.metrics.scale.worst" :key="row.source_id">
                    <th scope="row">{{ row.source_id }}</th><td>{{ count(row.delivered) }}</td><td>{{ count(row.missing) }}</td>
                    <td>{{ count(row.scheduled_p95_ns ?? undefined) }}</td>
                  </tr>
                </tbody>
              </table>
            </template>
            <dl v-if="attempt.metrics.endurance" class="facts" aria-label="Короткая проверка длительного профиля">
              <div><dt>Выборки ресурсов</dt><dd>{{ count(attempt.metrics.endurance.samples) }}</dd></div>
              <div><dt>Блоки журнала ресурсов</dt><dd>{{ count(attempt.metrics.endurance.blocks) }}</dd></div>
              <div><dt>Пиковая глубина очереди</dt><dd>{{ count(attempt.metrics.endurance.peak.queue) }}</dd></div>
              <div><dt>Пиковый объём данных, байт</dt><dd>{{ count(attempt.metrics.endurance.peak.disk) }}</dd></div>
              <div><dt>Сборки мусора</dt><dd>{{ count(attempt.metrics.endurance.gc_count) }}</dd></div>
              <div><dt>Суммарное время сборок мусора, нс</dt><dd>{{ count(attempt.metrics.endurance.gc_ns) }}</dd></div>
              <div><dt>CPU сборщика наблюдений, нс</dt><dd>{{ count(attempt.metrics.endurance.collector_cpu_ns) }}</dd></div>
              <template v-for="(node, role) in attempt.metrics.endurance.nodes" :key="role">
                <div><dt>Пиковый RSS {{ role }}, байт</dt><dd>{{ count(node.rss_peak_bytes) }}</dd></div>
                <div><dt>Пиковое число дескрипторов {{ role }}</dt><dd>{{ count(node.descriptor_peak) }}</dd></div>
              </template>
            </dl>
            <dl v-if="attempt.metrics.broker" class="facts" aria-label="Измерения брокера">
              <template v-if="attempt.metrics.broker.qos || attempt.metrics.broker.persistence">
                <div><dt>Квитанция брокера для запроса, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.request_broker_ack.p50 ?? undefined) }}</dd></div>
                <div><dt>Квитанция брокера для ответа, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.response_broker_ack.p50 ?? undefined) }}</dd></div>
              </template>
              <template v-else>
                <div><dt>Публикация запроса без квитанции, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.request_publish.p50 ?? undefined) }}</dd></div>
                <div><dt>Публикация ответа без квитанции, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.response_publish.p50 ?? undefined) }}</dd></div>
              </template>
              <div v-if="attempt.metrics.broker.request_consumer_ack">
                <dt>{{ attempt.metrics.broker.request_lag ? 'Запись позиции запроса, медиана, нс' : 'Отправка подтверждения потребителя, медиана, нс' }}</dt>
                <dd>{{ count(attempt.metrics.broker.request_consumer_ack.p50 ?? undefined) }}</dd>
              </div>
              <div v-if="attempt.metrics.broker.request_flush?.p50"><dt>Ответ брокера на flush запроса, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.request_flush.p50) }}</dd></div>
              <div v-if="attempt.metrics.broker.response_flush?.p50"><dt>Ответ брокера на flush ответа, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.response_flush.p50) }}</dd></div>
              <div v-if="attempt.metrics.broker.response_consumer_ack?.p50"><dt>Подтверждение чтения ответа, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.response_consumer_ack.p50) }}</dd></div>
              <div v-if="attempt.metrics.broker.response_commit"><dt>Запись позиции ответа, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.response_commit.p50 ?? undefined) }}</dd></div>
              <div v-if="attempt.metrics.broker.request_lag"><dt>Максимальное отставание потребителя</dt><dd>{{ count(attempt.metrics.broker.request_lag.max ?? undefined) }}</dd></div>
              <div><dt>Обработка у получателя, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.handler.p50 ?? undefined) }}</dd></div>
              <div><dt>Наблюдаемое CPU брокера, нс</dt><dd>{{ count(attempt.metrics.broker.cpu_ns) }}</dd></div>
              <div><dt>Пиковый RSS брокера, байт</dt><dd>{{ count(attempt.metrics.broker.rss_bytes) }}</dd></div>
              <div><dt>Данные в постоянном хранилище, байт</dt><dd>{{ count(attempt.metrics.broker.persisted_bytes) }}</dd></div>
            </dl>
            <p>RTT по прикладным ответам · {{ count(attempt.metrics.report.acknowledged) }} наблюдений.
              Короткая серия служит для проверки доставки. Ошибок {{ count(attempt.metrics.report.errors) }}.</p>
            <p v-if="attempt.metrics.report.planned !== attempt.metrics.report.acknowledged || attempt.metrics.skipped_ticks"
               class="error">Есть пропуски. Пропущено периодов опроса {{ attempt.metrics.skipped_ticks }}.
              Без подтверждения {{ attempt.metrics.report.unconfirmed }}. Отказы очереди учтены отдельно.</p>
            <p>Ответ тестового обработчика, часы отправителя.<template v-if="attempt.metrics.poll_ms"> RTT включает ожидание опроса.</template></p>
          </template>
          <details>
            <summary>Версии агентов и окружение</summary>
            <p>Ревизия {{ attempt.metrics.revision ?? 'не указана' }}{{ attempt.metrics.dirty ? ' · есть локальные изменения' : '' }}</p>
            <p v-if="attempt.metrics.builds.cpp">C++ · SHA-256 {{ attempt.metrics.builds.cpp }}</p>
            <p>Java · SHA-256 {{ attempt.metrics.builds.java }}</p>
          </details>
        </template>
        <StudyObservations v-if="attempt.files.some(file => file.name.endsWith('/index.json') && file.state === 'published')"
          :study="id" :run="run" :attempt="attempt" />
        <details v-if="attempt.files.length">
          <summary>Первичные данные и отчёты · {{ attempt.files.length }}</summary>
          <div class="actions">
            <button v-for="file in attempt.files" :key="file.id" :disabled="file.state !== 'published'" @click="save(file)">
              {{ file.state === 'published' ? 'Скачать' : 'Недоступен' }} {{ file.name }}
            </button>
          </div>
        </details>
      </div>
      </section>
    </details>
  </div>
</template>
