<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { api, HttpError, json } from '../api'
import { explain, root, type Capabilities, type Exchange, type Preview, type DurationProfile, type TransportRequest } from './studies'

const props = defineProps<{ capabilities: Capabilities, example: TransportRequest }>()
const emit = defineEmits<{ checked: [request: TransportRequest, preview: Preview], change: [], exchange: [value: Exchange] }>()
const draft = ref<TransportRequest>(JSON.parse(JSON.stringify(props.example)))
const sizes = ref(draft.value.workload.payload_bytes.join(', '))
const rates = ref(draft.value.workload.rate_per_second.join(', '))
const devices = ref(draft.value.workload.devices.join(', '))
const selection = ref([...new Set(draft.value.variants.map(item => item.adapter))].join('+'))
const pairedProfiles = draft.value.variants.length === 2 && ['T01', 'T17', 'T22'].includes(selection.value)
const profile = ref(pairedProfiles ? 'both' : draft.value.variants[0].profile)
const scenario = ref(draft.value.scenario?.id ?? '')
const duration = ref<DurationProfile>(draft.value.scenario?.duration_profile ?? 'pilot')
const extended = computed(() => scenario.value === 'S10' && duration.value !== 'pilot')
const scenarioProfile = computed(() => props.capabilities.scenario_catalog?.scenarios.find(item => item.id === scenario.value))
const resourceProfiles: Record<string, string> = { smoke: 'Короткая проверка', validation: 'Приёмка', research: 'Исследование' }
const idle = computed(() => scenario.value === 'S01')
const telemetry = computed(() => scenario.value === 'S02' || scenario.value === 'S06')
const commands = computed(() => draft.value.workload.direction === 'java_to_cpp')
const selected = computed(() => props.capabilities.variants?.filter(item => selection.value.split('+').includes(item.adapter)) ?? [])
const nodes = computed(() => selected.value.length > 0 && selected.value.every(item => item.nodes))
const single = computed(() => selection.value === 'T01')
const native = computed(() => selected.value.some(item => item.codec === 'bytes'))
const ipc = computed(() => selected.value.some(item => ['uds', 'mmap', 'grpc_uds'].includes(item.protocol)))
const mqtt = computed(() => selection.value === 'T10')
const rabbit = computed(() => selection.value === 'T20')
const kafka = computed(() => selection.value === 'T21')
const nats = computed(() => selection.value === 'T22')
const broker = computed(() => mqtt.value || rabbit.value || kafka.value || nats.value)
const longPoll = computed(() => selection.value === 'T14')
const sseRest = computed(() => selection.value === 'T15')
const unary = computed(() => selection.value === 'T17')
const loopback = computed(() => ['T18', 'T19', 'T20', 'T21', 'T22'].includes(selection.value))
watch([selected, () => draft.value.workload.direction, telemetry, idle], () => {
  emit('exchange', { direction: draft.value.workload.direction,
    message: native.value ? 'Вызов' : idle.value ? 'Фоновый обмен' : commands.value ? 'Команда' : telemetry.value ? 'Телеметрия' : 'Тревога',
    formats: [...new Set(selected.value.map(item => item.codec))] })
}, { immediate: true })
function installed(ids: string[]) {
  return ids.every(id => props.capabilities.variants?.some(item => item.adapter === id && item.available))
}
watch(selection, () => {
  if (native.value) scenario.value = ''
  if (!broker.value && draft.value.fault_profile?.startsWith('stop_broker_')) draft.value.fault_profile = 'stop_java_after'
  if (!single.value) profile.value = nats.value ? 'nats-core' : kafka.value ? 'kafka-ordered' : rabbit.value ? 'rabbit-durable' : mqtt.value ? 'mqtt-qos1' : longPoll.value ? 'long-poll'
    : sseRest.value ? 'sse-rest' : unary.value ? 'unary-reuse' : native.value || ipc.value ? 'local' : 'controlled'
  if (native.value) {
    draft.value.placement = 'in_process'
    draft.value.workload.direction = 'java_native'
  } else {
    if (ipc.value || mqtt.value || loopback.value || draft.value.placement === 'in_process') draft.value.placement = 'same_host'
    if (draft.value.workload.direction === 'java_native') draft.value.workload.direction = 'cpp_to_java'
  }
})
watch(scenario, id => {
  if (['S01', 'S07', 'S08', 'S09', 'S10'].includes(id)) draft.value.placement = 'same_host'
  if (['S01', 'S02', 'S03', 'S06', 'S07', 'S08', 'S09', 'S10'].includes(id)) draft.value.workload.direction = 'cpp_to_java'
  if (id === 'S04' || id === 'S05') draft.value.workload.direction = 'java_to_cpp'
  if (id === 'S09') draft.value.workload.rate_basis ??= 'total'
  else delete draft.value.workload.rate_basis
  if (id === 'S07') draft.value.fault_profile = 'stop_java_after'
  else if (id === 'S08') draft.value.fault_profile = 'network_delay'
  else if (id !== 'S04' || !draft.value.fault_profile?.startsWith('command_')) draft.value.fault_profile = 'none'
  if (!id || !draft.value.resource_profile) draft.value.resource_profile = 'smoke'
  if (id !== 'S10') duration.value = 'pilot'
})
watch(extended, value => {
  if (value) {
    draft.value.resource_profile = 'research'
    rates.value = '1'
  }
})
const form = ref<HTMLFormElement>()
const busy = ref(false)
const field = ref('')
const error = ref('')
const timing = [
  ['warmup_s', 'Прогрев, с'], ['measure_s', 'Измерение, с'],
  ['drain_s', 'Ожидание подтверждений, с'], ['cooldown_s', 'Пауза после прогона, с'],
] as const
watch([draft, sizes, rates, devices, profile, selection, scenario, duration], () => {
  error.value = ''
  field.value = ''
  emit('change')
}, { deep: true })

function numbers(input: string, name: string) {
  const values = input.split(',').map(s => s.trim())
  if (values.some(value => !/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))))
    throw new HttpError(400, '', 'invalid', name)
  return values.map(Number)
}
function revealField(field: HTMLElement | null | undefined) {
  const section = field?.closest('details')
  if (section) section.open = true
}
async function preview() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  field.value = ''
  try {
    const request: TransportRequest = JSON.parse(JSON.stringify(draft.value))
    if (scenario.value && props.capabilities.scenario_catalog)
      request.scenario = { id: scenario.value, version: props.capabilities.scenario_catalog.version }
    else delete request.scenario
    if (request.scenario?.id === 'S10') {
      request.scenario.duration_profile = duration.value
      const seconds = scenarioProfile.value?.duration_profiles?.[duration.value]?.seconds
      if (seconds !== undefined) {
        request.resource_profile = 'research'
        request.timing.measure_s = seconds
      }
    }
    request.workload.corpus = idle.value ? 'empty' : telemetry.value ? 'snapshot' : native.value ? 'bytes' : commands.value ? 'command' : 'alert'
    request.workload.payload_bytes = idle.value ? [0] : numbers(sizes.value, 'payload_bytes')
    request.workload.rate_per_second = idle.value ? [0] : numbers(rates.value, 'rate_per_second')
    request.workload.devices = idle.value ? [1] : numbers(devices.value, 'devices')
    request.variants = selected.value.flatMap(item => {
      const profiles = profile.value === 'both' ? item.profiles
        : [item.profiles.includes(profile.value) ? profile.value : item.profiles[0]]
      return profiles.map(value => ({ adapter: item.adapter, codec: item.codec, profile: value }))
    })
    const result = await api<Preview>(root + '/preview', json(request))
    emit('checked', request, result)
  } catch (reason) {
    const name = reason instanceof HttpError ? reason.field?.split('/').filter(k => !/^\d+$/.test(k)).pop() : ''
    const aliases: Record<string, string> = { timing: 'measure_s', workload: 'payload_bytes', corpus: 'payload_bytes' }
    field.value = aliases[name ?? ''] ?? name ?? ''
    error.value = explain(reason)
  } finally {
    busy.value = false
    await nextTick()
    const invalid = form.value?.querySelector<HTMLElement>('[aria-invalid=true]')
    revealField(invalid)
    invalid?.focus()
  }
}
</script>

<template>
  <form ref="form" @submit.prevent="preview" @invalid.capture="revealField($event.target as HTMLElement)">
    <fieldset :disabled="busy || !capabilities.operator">
      <legend>Параметры передачи</legend>
      <div class="fields">
        <label v-if="capabilities.scenario_catalog">Сценарий нагрузки
          <select v-model="scenario">
            <option value="">Свой план</option>
            <option v-for="item in capabilities.scenario_catalog.scenarios" :key="item.id" :value="item.id"
              :disabled="!selected.every(adapter => item.adapters.includes(adapter.adapter))">{{ item.name }}</option>
          </select>
        </label>
        <label v-if="scenarioProfile">Профиль нагрузки
          <select v-model="draft.resource_profile" :disabled="extended" :aria-invalid="field === 'resource_profile'">
            <option v-for="id in scenarioProfile.resource_profiles" :key="id" :value="id">{{ resourceProfiles[id] ?? id }}</option>
          </select>
        </label>
        <label v-if="scenario === 'S10'">Профиль длительности
          <select v-model="duration">
            <option value="pilot">Короткий пилот</option>
            <option value="24h">24 часа</option>
            <option value="72h">72 часа</option>
          </select>
        </label>
        <p v-if="extended">Требуется исследовательский стенд. Поддерживаются T01 со штатным опросом и T03, до 1 события/с и 512 байт.</p>
        <p v-else-if="scenario === 'S10'">Серии на 24 и 72 часа требуют исследовательского стенда.</p>
        <label>Адаптер
          <select v-model="selection" aria-label="Адаптер">
            <option v-for="item in capabilities.variants" :key="item.adapter" :value="item.adapter" :disabled="!item.available">
              {{ item.adapter }} · {{ item.protocol.toUpperCase() }} · {{ item.codec }}
              {{ item.reason === 'adapter_not_installed' ? '· не установлен' : '' }}
            </option>
            <option value="T01+T02" :disabled="!installed(['T01', 'T02'])">T01 и T02 · сравнить JSON и Protobuf</option>
            <option value="T08+T09" :disabled="!installed(['T08', 'T09'])">T08 и T09 · JNI и FFM</option>
            <option value="T08+T09+T11" :disabled="!installed(['T08', 'T09', 'T11'])">T08, T09 и T11 · JNI, FFM и JNA</option>
            <option value="T04+T06+T07" :disabled="!installed(['T04', 'T06', 'T07'])">T04, T06 и T07 · WSS и локальный IPC</option>
            <option value="T04+T06" :disabled="!installed(['T04', 'T06'])">T04 и T06 · WSS и UDS</option>
            <option value="T06+T12" :disabled="!installed(['T06', 'T12'])">T06 и T12 · Protobuf и JSON через UDS</option>
            <option value="T05+T13" :disabled="!installed(['T05', 'T13'])">T05 и T13 · gRPC через TCP и UDS</option>
            <option value="T01+T14" :disabled="!installed(['T01', 'T14'])">T01 и T14 · обычный и длительный опрос HTTPS</option>
            <option value="T14+T15" :disabled="!installed(['T14', 'T15'])">T14 и T15 · длительный опрос и SSE</option>
            <option value="T04+T16" :disabled="!installed(['T04', 'T16'])">T04 и T16 · Protobuf через WSS и TCP</option>
            <option value="T05+T17" :disabled="!installed(['T05', 'T17'])">T05 и T17 · поток и отдельные вызовы gRPC</option>
            <option value="T03+T04" :disabled="!installed(['T03', 'T04'])">T03 и T04 · сравнить JSON и Protobuf по WSS</option>
            <option value="T02+T04+T05" :disabled="!installed(['T02', 'T04', 'T05'])">T02, T04, T05 · три транспорта Protobuf</option>
            <option value="T01+T02+T03+T04+T05" :disabled="!installed(['T01', 'T02', 'T03', 'T04', 'T05'])">Сравнить все пять вариантов</option>
          </select>
        </label>
        <label>Направление
          <select v-model="draft.workload.direction">
            <option v-if="native" value="java_native">Java → библиотека C++</option>
            <option v-else-if="scenario === 'S04' || scenario === 'S05'" value="java_to_cpp">Java → C++ · команды</option>
            <option v-else value="cpp_to_java">C++ → Java · {{ idle ? 'фоновый обмен' : telemetry ? 'снимки и тревоги' : 'тревоги' }}</option>
            <option v-if="!native && !scenario" value="java_to_cpp">Java → C++ · команды</option>
          </select>
        </label>
        <label v-if="scenario === 'S04'">Поведение первой команды
          <select v-model="draft.fault_profile" :aria-invalid="field === 'fault_profile'">
            <option value="none">Штатное выполнение</option>
            <option value="command_retry">Потеря первого результата и повтор</option>
            <option value="command_reject">Подтверждённый отказ</option>
            <option value="command_timeout">Истечение срока ожидания результата</option>
          </select>
        </label>
        <label v-if="scenario === 'S07'">Управляемый останов
          <select v-model="draft.fault_profile" :aria-invalid="field === 'fault_profile'">
            <option value="stop_java_before">Java-агент до первого подтверждения</option>
            <option value="stop_java_after">Java-агент после первого подтверждения</option>
            <option value="stop_cpp_before">C++-агент до первого подтверждения</option>
            <option value="stop_cpp_after">C++-агент после первого подтверждения</option>
            <option v-if="broker" value="stop_broker_before">Брокер до первого подтверждения</option>
            <option v-if="broker" value="stop_broker_after">Брокер после первого подтверждения</option>
            <option value="stop_coordinator_after">Координатор после первого подтверждения</option>
          </select>
        </label>
        <label v-if="scenario === 'S08'">Сетевое воздействие
          <select v-model="draft.fault_profile" :aria-invalid="field === 'fault_profile'">
            <option value="network_delay">Задержка 80 мс</option>
            <option value="network_jitter">Задержка 80 мс с вариацией 30 мс</option>
            <option value="network_loss">Потеря 20% пакетов</option>
            <option value="network_rate">Ограничение до 128 кбит/с</option>
            <option value="network_outage">Полный разрыв</option>
          </select>
        </label>
        <label>Профиль обмена
          <select v-model="profile">
            <option v-if="single" value="poll-v1">poll-v1 · штатный опрос</option>
            <template v-if="mqtt">
              <option v-for="qos in [0, 1, 2]" :key="qos" :value="'mqtt-qos' + qos">MQTT QoS {{ qos }}</option>
            </template>
            <option v-else-if="rabbit" value="rabbit-durable">rabbit-durable · постоянные очереди</option>
            <option v-else-if="kafka" value="kafka-ordered">kafka-ordered · упорядоченная доставка</option>
            <template v-else-if="nats">
              <option value="nats-core">NATS Core · оперативная передача</option>
              <option value="nats-jetstream">JetStream · сохранение сообщений</option>
            </template>
            <option v-else-if="native || ipc" value="local">local · {{ native ? 'C ABI' : 'локальный IPC' }}</option>
            <option v-else-if="longPoll" value="long-poll">long-poll · ожидание команд до 750 мс</option>
            <option v-else-if="sseRest" value="sse-rest">sse-rest · уведомления SSE и результаты через HTTPS</option>
            <template v-else-if="unary">
              <option value="unary-reuse">unary-reuse · повторно используемый канал</option>
              <option value="unary-cold">unary-cold · новый канал на вызов</option>
            </template>
            <option v-else value="controlled">controlled · управляемый</option>
            <option v-if="single || unary || nats" value="both">Оба профиля · парное сравнение</option>
          </select>
        </label>
        <label v-if="!idle">Размер события, байт
          <input v-model="sizes" required
            :aria-invalid="field === 'payload_bytes'" :aria-describedby="error ? 'study-error' : 'study-lists'">
        </label>
        <label v-if="!idle">Скорость, событий/с
          <input v-model="rates" required
            :aria-invalid="field === 'rate_per_second'" :aria-describedby="error ? 'study-error' : undefined">
        </label>
        <label v-if="scenario === 'S09'">Шкала скорости
          <select v-model="draft.workload.rate_basis" :aria-invalid="field === 'rate_basis'">
            <option value="total">Общая скорость всех устройств</option>
            <option value="per_device">Скорость каждого устройства</option>
          </select>
        </label>
        <label>Повторы
          <input v-model.number="draft.repetitions" type="number" min="1" required :aria-invalid="field === 'repetitions'" :aria-describedby="error ? 'study-error' : undefined">
        </label>
      </div>
      <p id="study-lists" v-if="!idle">Для матрицы укажите размеры, скорости и число устройств через запятую.</p>
      <details class="transport-details">
        <summary>Дополнительные параметры</summary>
        <div class="fields">
          <label>Размещение
            <select v-model="draft.placement">
              <option v-if="native" value="in_process">Вызов внутри процесса агента</option>
              <option v-else value="same_host">{{ ipc ? 'Два процесса на одном хосте' : 'Один хост' }}</option>
              <option v-if="!ipc && !native && !mqtt && !loopback && !idle" value="two_hosts" :disabled="!nodes">Два изолированных узла</option>
            </select>
          </label>
          <label v-if="!idle">Имитируемые устройства
            <input v-model="devices" required :aria-invalid="field === 'devices'" aria-describedby="study-lists">
          </label>
          <label>Seed данных
            <input v-model="draft.workload.seed" inputmode="numeric" required :aria-invalid="field === 'seed'" :aria-describedby="error ? 'study-error' : undefined">
          </label>
          <label>Seed порядка
            <input v-model="draft.order_seed" inputmode="numeric" required :aria-invalid="field === 'order_seed'" :aria-describedby="error ? 'study-error' : undefined">
          </label>
          <label v-for="[key, title] in timing" :key="key">{{ title }}
            <input v-if="key === 'measure_s' && extended" type="number" readonly
              :value="scenarioProfile?.duration_profiles?.[duration]?.seconds">
            <input v-else v-model.number="draft.timing[key]" type="number" :min="key === 'measure_s' ? 1 : 0" required
              :aria-invalid="field === key" :aria-describedby="error ? 'study-error' : undefined">
          </label>
        </div>
      </details>
      <p v-if="error" id="study-error" class="error" role="alert">{{ error }}</p>
    </fieldset>
    <details>
      <summary>Ограничения транспорта</summary>
      <p v-if="idle">В отчёте будут фоновые обмены и ресурсы процессов.</p>
      <p v-else-if="native">Отдельная JVM загружает библиотеку C++ с ABI 1. Результат вызова проверяется по эталонной сумме.</p>
      <p v-else-if="ipc">Один запрос в обработке. Предел тела Protobuf 1 МиБ. UDS использует четырёхбайтовый префикс, mmap — две очереди по 8 слотов.</p>
      <p v-else-if="mqtt">Изолированный брокер и два агента на одном хосте. Выполнение подтверждает получатель команды.</p>
      <p v-else-if="single && commands">Одна команда за опрос. Результат возвращается при следующем опросе. Период poll-v1 составляет 2 с, controlled — 100 мс.</p>
      <p v-else-if="single">Для poll-v1 период опроса 2 с, до 64 событий в пачке. При скорости выше 32 событий/с очередь может расти.</p>
      <p v-if="!nodes && !native">Два узла недоступны для выбранного набора адаптеров.</p>
      <p>Поддерживаемые сочетания нагрузки и длительности проверяются при расчёте плана.</p>
    </details>
    <div class="actions">
      <button class="primary" :disabled="busy || !capabilities.operator || !capabilities.available || (draft.placement === 'two_hosts' && !nodes || !selected.every(item => item.available))">
        {{ busy ? 'Проверка…' : 'Проверить план' }}
      </button>
      <slot name="actions" />
    </div>
  </form>
</template>

<style scoped>
fieldset { padding: 0; border: 0; min-width: 0; margin-inline: 0 }
legend { font-weight: 650; padding: 0 0 12px }
#study-lists, .transport-details { margin-top: .7rem }
[aria-invalid=true] { border-color: #b62032 }
.error { margin-top: 12px }
</style>
