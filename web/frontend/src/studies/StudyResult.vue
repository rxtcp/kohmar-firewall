<script setup lang="ts">
import { ref } from 'vue'
import CodecResult from './CodecResult.vue'
import NativeResult from './NativeResult.vue'
import { download } from '../api'
import { count } from '../format'
import { explain, label, pageSize, path, type Run } from './studies'

const props = defineProps<{ id: string, runs: Run[], total: number, offset: number }>()
defineEmits<{ page: [offset: number] }>()
const error = ref('')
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
    <section v-for="run in runs" :key="run.id" class="timeline" :aria-label="'Прогон ' + (run.ordinal + 1)">
      <h3>Прогон {{ run.ordinal + 1 }}</h3>
      <p v-if="run.parameters?.level === 'codec'">{{ run.parameters.variants[0].adapter }} · {{ run.parameters.workload.corpus }} ·
        {{ run.parameters.workload.payload_bytes[0] }} байт · повтор {{ run.repeat_index + 1 }}.
        Независимых повторов принято {{ accepted(run) }} из {{ run.parameters.repetitions }}.</p>
      <p v-else-if="run.parameters">{{ run.parameters.variants[0].adapter }} ·
        {{ run.parameters.placement === 'in_process' ? 'Java → библиотека C++' : run.parameters.workload.direction === 'java_to_cpp' ? 'Java → C++' : 'C++ → Java' }} ·
        {{ run.parameters.placement === 'in_process' ? 'одна JVM' : run.parameters.placement === 'two_hosts' ? 'два узла' : 'один хост' }} · {{ run.parameters.variants[0].profile }} · {{ run.parameters.workload.payload_bytes[0] }} байт ·
        {{ run.parameters.workload.rate_per_second[0] }} событий/с · повтор {{ run.repeat_index + 1 }}</p>
      <p v-if="!run.attempts?.length">Ожидает запуска</p>
      <div class="series" v-for="attempt in run.attempts" :key="attempt.id">
        <p>Попытка {{ attempt.id }} · {{ attempt.selected ? 'Выбрана · ' : '' }}{{ label(attempt.phase) }} · {{ label(attempt.validity) }}
          <span v-if="attempt.reason"> · {{ attempt.reason }} · {{ label(attempt.last_phase ?? attempt.phase) }}</span>
        </p>
        <template v-if="attempt.metrics">
          <CodecResult v-if="attempt.metrics.level === 'codec'" :report="attempt.metrics.report" />
          <NativeResult v-else-if="attempt.metrics.level === 'native'" :report="attempt.metrics.report" />
          <template v-else>
            <p v-if="run.parameters.variants[0].adapter === 'T06'">UDS · Protobuf · локальные полномочия</p>
            <p v-else-if="run.parameters.variants[0].adapter === 'T07'">mmap · Protobuf · две очереди по 8 слотов</p>
            <p v-else-if="attempt.metrics.broker">MQTT 3.1.1 · Protobuf · Mosquitto {{ attempt.metrics.broker.version }} · QoS {{ attempt.metrics.broker.qos }}</p>
            <p v-else><template v-if="attempt.metrics.poll_ms">Период {{ attempt.metrics.poll_ms }} мс · HTTPS</template>
              <template v-else-if="run.parameters.variants[0].adapter === 'T05'">gRPC · HTTP/2</template>
              <template v-else>WSS · без опроса</template> с mTLS · {{ run.parameters.variants[0].codec }}.</p>
            <dl class="facts">
              <div><dt>Запланировано</dt><dd>{{ count(attempt.metrics.report.planned) }}</dd></div>
              <div><dt>Принято в очередь</dt><dd>{{ count(attempt.metrics.report.submitted) }}</dd></div>
              <div><dt>Доставлено уникальных</dt><dd>{{ count(attempt.metrics.report.delivered) }}</dd></div>
              <div><dt>Подтверждено</dt><dd>{{ count(attempt.metrics.report.acknowledged) }}</dd></div>
              <div><dt>Отказы очереди</dt><dd>{{ count(attempt.metrics.report.unsent) }}</dd></div>
              <div><dt>Повторы</dt><dd>{{ count(attempt.metrics.report.duplicates) }}</dd></div>
              <div v-if="attempt.metrics.queue_peak != null"><dt>Максимум очереди</dt><dd>{{ attempt.metrics.queue_peak }} / 512</dd></div>
              <div><dt>Медиана RTT, нс</dt><dd>{{ count(attempt.metrics.report.rtt.p50 ?? undefined) }}</dd></div>
              <div><dt>p95 RTT, нс</dt><dd>{{ count(attempt.metrics.report.rtt.p95 ?? undefined) }}</dd></div>
            </dl>
            <dl v-if="attempt.metrics.broker" class="facts" aria-label="Измерения брокера">
              <template v-if="attempt.metrics.broker.qos">
                <div><dt>Квитанция брокера для запроса, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.request_broker_ack.p50 ?? undefined) }}</dd></div>
                <div><dt>Квитанция брокера для ответа, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.response_broker_ack.p50 ?? undefined) }}</dd></div>
              </template>
              <template v-else>
                <div><dt>Публикация запроса без квитанции, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.request_publish.p50 ?? undefined) }}</dd></div>
                <div><dt>Публикация ответа без квитанции, медиана, нс</dt><dd>{{ count(attempt.metrics.broker.response_publish.p50 ?? undefined) }}</dd></div>
              </template>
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
  </div>
</template>
