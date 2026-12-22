<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { count } from '../format'
import type { Preview, Origin, Request } from './studies'

const props = defineProps<{ plan: Preview, busy: boolean, origin?: Origin }>()
const codec = computed(() => props.plan.plan.parameters.level === 'codec')
const native = computed(() => props.plan.plan.parameters.placement === 'in_process')
const unixSocket = (adapter: string) => adapter === 'T06' || adapter === 'T12'
const ipc = computed(() => props.plan.plan.parameters.variants.some(item => unixSocket(item.adapter) || ['T07', 'T13'].includes(item.adapter)))
const names: Record<string, string> = {
  direction: 'Направление', placement: 'Размещение', seed: 'Seed данных', order_seed: 'Seed порядка', repetitions: 'Повторы', variants: 'Профили',
  scenario: 'Сценарий нагрузки',
  fault_profile: 'Профиль воздействия', duration_profile: 'Профиль длительности', rate_basis: 'Шкала скорости',
  rate_per_second: 'Скорость, событий/с', devices: 'Число устройств', payload_bytes: 'Размер, байт',
  warmup_s: 'Прогрев, с', measure_s: 'Измерение, с', drain_s: 'Ожидание, с', cooldown_s: 'Пауза, с',
  generator_version: 'Версия генератора', scheduler_version: 'Версия планировщика',
  one_device_only: 'Поддерживается одно устройство', memory_limit: 'Лимит памяти',
  disk_limit: 'Лимит диска', body_limit: 'Лимит тела запроса',
  scenario_adapter: 'Адаптер недоступен для этого сценария', resource_profile: 'Лимит профиля нагрузки',
  duration_variant: 'Профиль транспорта недоступен для такой длительности', duration_workload: 'Лимит длительной серии',
  not_enough_events_for_sources: 'Недостаточно событий для всех устройств', scenario_limit: 'Лимит сценария',
  cpu_profile: 'Профиль CPU', cpu_allowed: 'Разрешённые CPU', image: 'Образ', cpu_model: 'Процессор',
  plan_sha256: 'План', inputs_sha256: 'Входы', schedule_sha256: 'Расписание', profile_sha256: 'Профиль',
  order_sha256: 'Порядок', java_sha256: 'Агент Java', cpp_sha256: 'Агент C++', kernel: 'Ядро',
}
function parameters(request: Request, proof?: Record<string, string>) {
  const entries = { placement: request.placement, ...request.workload, ...(request.level === 'transport' ? request.timing : {}), repetitions: request.repetitions,
    ...(request.level === 'transport' && request.scenario ? { scenario: request.scenario.id + ' / v' + request.scenario.version,
      ...(request.scenario.duration_profile ? { duration_profile: request.scenario.duration_profile } : {}),
      ...(request.fault_profile ? { fault_profile: request.fault_profile } : {}),
      ...(request.resource_profile ? { resource_profile: request.resource_profile } : {}) } : {}),
    order_seed: request.order_seed, variants: request.variants.map(item => item.adapter + '/' + item.profile), ...proof }
  return Object.fromEntries(Object.entries(entries).map(([key, value]) =>
    [key, Array.isArray(value) ? value.join(', ') : String(value)]))
}
const comparison = computed(() => {
  if (!props.origin) return []
  const source = parameters(props.origin.study.request, props.origin.study.proof)
  const target = parameters(props.plan.plan.parameters, props.plan.proof)
  return [...new Set([...Object.keys(source), ...Object.keys(target)])].map(key => ({
    key, from: source[key], to: target[key], changed: source[key] !== target[key],
  }))
})
const changed = computed(() => comparison.value.filter(item => item.changed))
const unknown = computed(() => !props.origin?.study.proof ||
  comparison.value.some(item => !item.from || !item.to || item.from === 'unavailable' || item.to === 'unavailable'))
defineEmits<{ launch: [] }>()
const title = ref<HTMLElement>()
onMounted(() => title.value?.focus())
</script>

<template>
  <section class="scenario" aria-label="Предварительный план">
    <h3 ref="title" tabindex="-1">План проверен</h3>
    <p>{{ plan.available ? 'Агенты готовы' : 'Агенты недоступны' }} · {{ native ? 'Вызов внутри процесса агента' : plan.plan.parameters.placement === 'two_hosts' ? 'два изолированных узла' : 'один хост' }}
      <template v-if="codec"> · 2 процесса подготовки и 2 измерителя · без сети</template>
      <template v-else-if="native"> · одна JVM · ABI 1</template>
      <template v-else-if="ipc"> · Два процесса на одном хосте</template>
      <template v-else> · 2 процесса</template>
      <template v-if="plan.plan.parameters.level === 'transport' && !native">
        · Логических устройств {{ plan.plan.parameters.workload.devices.map(count).join(', ') }}
      </template>
    </p>
    <p v-if="native">
      {{ plan.plan.parameters.variants.map(item => item.adapter).join(' / ') }} · байтовый вход ·
      результат вызова проверяется по ожидаемой сумме. Пакет до четырёх элементов.
    </p>
    <p v-else-if="plan.plan.parameters.level === 'transport'">
      {{ plan.plan.parameters.scenario?.id === 'S01' ? 'Простой · нулевая полезная нагрузка'
        : plan.plan.parameters.workload.direction === 'java_to_cpp' ? 'Java → C++ · команды' : 'C++ → Java · телеметрия' }} ·
      подтверждение тестового обработчика · без сжатия.
      <span v-for="item in plan.plan.parameters.variants" :key="item.adapter + item.profile">
        {{ item.adapter }} / {{ item.codec }} / {{ item.profile }} ·
        <template v-if="unixSocket(item.adapter)">UDS · C++ и Java с общим UID · префикс 4 байта · тело до 1 МиБ</template>
        <template v-else-if="item.adapter === 'T07'">mmap · две очереди по 8 слотов · семафоры POSIX · тело до 1 МиБ</template>
        <template v-else-if="item.adapter === 'T10'">
          MQTT · два соединения с локальным брокером · QoS {{ item.profile.at(-1) }} ·
          {{ item.profile === 'mqtt-qos0' ? 'публикация без квитанции брокера' : 'отдельные квитанции брокера и получателя' }}
        </template>
        <template v-else-if="['T03', 'T04'].includes(item.adapter)">WSS с mTLS · отправка без опроса · одно сообщение</template>
        <template v-else-if="item.adapter === 'T05'">gRPC с mTLS · HTTP/2 · один двунаправленный поток</template>
        <template v-else-if="item.adapter === 'T13'">gRPC с mTLS через UDS · HTTP/2 · один двунаправленный поток</template>
        <template v-else-if="item.adapter === 'T14'">HTTPS с mTLS · {{ plan.plan.parameters.workload.direction === 'java_to_cpp'
          ? 'ожидание команды до 750 мс' : 'телеметрия каждые 500 мс' }}</template>
        <template v-else-if="item.adapter === 'T15'">mTLS · команды через SSE · результаты и телеметрия через HTTPS REST</template>
        <template v-else-if="item.adapter === 'T16'">TCP с mTLS · 4 байта длины · кадр Protobuf до 1 МиБ</template>
        <template v-else-if="item.adapter === 'T20'">RabbitMQ · постоянные очереди · подтверждение публикации и подтверждение обработчика</template>
        <template v-else-if="item.adapter === 'T22'">{{ item.profile === 'nats-jetstream'
          ? 'JetStream · сохранение и подтверждение публикации' : 'NATS Core · оперативная передача' }} · прикладной ответ</template>
        <template v-else-if="item.adapter === 'T21'">Kafka · один раздел на поток · подтверждение публикации и запись позиции чтения</template>
        <template v-else-if="item.adapter === 'T19'">QUIC · TLS 1.3 с взаимной аутентификацией · отдельные потоки команд и телеметрии</template>
        <template v-else-if="item.adapter === 'T18'">ZeroMQ ROUTER/DEALER · CURVE · TCP на одном хосте</template>
        <template v-else-if="item.adapter === 'T17'">gRPC Unary с mTLS · {{ item.profile === 'unary-cold' ? 'новый канал на вызов' : 'один канал на серию' }}</template>
        <template v-else>HTTPS с mTLS · {{ item.profile === 'poll-v1' ? 2000 : plan.plan.parameters.workload.direction === 'java_to_cpp' ? 100 : 500 }} мс.</template>
      </span>
    </p>
    <table>
      <caption>Расчёт последовательного запуска</caption>
      <tbody>
        <tr><th>Комбинации до отбора</th><td>{{ plan.candidates }}</td></tr>
        <tr><th>Допущено</th><td>{{ plan.combinations }}</td></tr>
        <tr><th>Повторы</th><td>{{ plan.plan.parameters.repetitions }}</td></tr>
        <tr><th>Прогоны</th><td>{{ plan.runs }}</td></tr>
        <tr><th>{{ codec ? 'Логические образцы' : 'Сообщения' }}</th><td>{{ count(plan.messages) }}</td></tr>
        <tr><th>{{ codec ? 'Прогрев, минимум' : 'Время фаз, минимум' }}</th><td>{{ count(plan.seconds) }} с</td></tr>
        <tr><th>Резерв запуска и очистки</th><td>{{ count(plan.startup_s) }} с + {{ count(plan.cleanup_s) }} с</td></tr>
        <tr><th>Резерв восстановления</th><td>{{ count(plan.recovery_s) }} с</td></tr>
        <tr><th>Резерв повторных попыток</th><td>{{ count(plan.retry_s) }} с</td></tr>
        <tr><th>Резерв диска</th><td>{{ count(plan.reserved_bytes) }} байт</td></tr>
      </tbody>
    </table>
    <p>Порядок фиксируется до старта. При прерывании разрешена одна повторная попытка.
      Для расчёта используется первый проверенный результат.</p>
    <ul v-if="plan.exclusions.length" aria-label="Исключённые комбинации">
      <li v-for="(row, index) in plan.exclusions" :key="index">
        {{ row.variant.transport }} · {{ row.variant.size }} байт · {{ row.variant.rate }} событий/с ·
        устройств {{ row.variant.devices }}. {{ names[row.reason] ?? row.reason }}
      </li>
    </ul>
    <details>
      <summary>Порядок прогонов</summary>
      <ol><li v-for="(trial, index) in plan.order" :key="index">{{ trial.variant.transport }} ·
        {{ trial.variant.size }} байт · <template v-if="!codec">{{ trial.variant.rate }} событий/с · </template>повтор {{ trial.repeat + 1 }}
      </li></ol>
    </details>
    <template v-if="origin">
      <h3>{{ changed.length ? 'Условия изменились' : unknown ? 'Часть условий неизвестна' : 'Проверенные условия совпадают' }}</h3>
      <p v-if="changed.length && origin.relation === 'reproduce'">Результаты следует сравнивать с учётом изменённых условий.</p>
      <p v-if="unknown">Точное воспроизведение нельзя подтвердить.</p>
      <p>Источник {{ origin.study.id }}. У нового исследования будет собственный ID и полный набор прогонов.</p>
      <table v-if="changed.length">
        <caption>Отличия от исходного исследования</caption>
        <thead><tr><th>Условие</th><th>Было</th><th>Стало</th></tr></thead>
        <tbody><tr v-for="row in changed" :key="row.key"><th>{{ names[row.key] ?? row.key }}</th>
          <td>{{ row.from ?? 'Нет данных' }}</td><td>{{ row.to ?? 'Нет данных' }}</td></tr></tbody>
      </table>
      <details>
        <summary>Сравнить версии, входы, сборки и окружение</summary>
        <dl><div v-for="row in comparison" :key="row.key">
          <dt>{{ names[row.key] ?? row.key }}</dt><dd>{{ row.from ?? 'Нет данных' }} → {{ row.to ?? 'Нет данных' }}</dd>
        </div></dl>
      </details>
    </template>
    <details><summary>Нормализованный план и SHA-256</summary>
      <code>{{ plan.plan_sha256 }}</code>
      <pre>{{ JSON.stringify(plan.plan, null, 2) }}</pre>
    </details>
    <p>План фиксируется при запуске. Закрытие вкладки оставит серию на сервере. Данные хранятся 30 дней.</p>
    <button class="primary" :disabled="busy || !plan.available" @click="$emit('launch')">
      {{ busy ? 'Запуск…' : 'Запустить исследование' }}
    </button>
  </section>
</template>

<style scoped>
table { table-layout: fixed; width: 100%; min-width: 0 }
td, th { white-space: normal; overflow-wrap: anywhere; padding: 6px; text-align: left }
caption { text-align: left; font-weight: 650 }
ol, ul { padding-inline-start: 1.4rem; max-height: 15rem; overflow: auto }
pre { white-space: pre-wrap; font-size: .86rem; max-height: 20rem; overflow: auto }
</style>
