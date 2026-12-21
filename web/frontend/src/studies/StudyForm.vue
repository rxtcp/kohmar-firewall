<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { api, HttpError, json } from '../api'
import { explain, root, type Capabilities, type Preview, type TransportRequest } from './studies'

const props = defineProps<{ capabilities: Capabilities, example: TransportRequest }>()
const emit = defineEmits<{ checked: [request: TransportRequest, preview: Preview], change: [] }>()
const draft = ref<TransportRequest>(JSON.parse(JSON.stringify(props.example)))
const sizes = ref(draft.value.workload.payload_bytes.join(', '))
const rates = ref(draft.value.workload.rate_per_second.join(', '))
const devices = ref(draft.value.workload.devices.join(', '))
const selection = ref([...new Set(draft.value.variants.map(item => item.adapter))].join('+'))
const profile = ref(draft.value.variants.filter(item => item.adapter === 'T01').length === 2 ? 'both' : draft.value.variants[0].profile)
const commands = computed(() => draft.value.workload.direction === 'java_to_cpp')
const selected = computed(() => props.capabilities.variants?.filter(item => selection.value.split('+').includes(item.adapter)) ?? [])
const nodes = computed(() => selected.value.length > 0 && selected.value.every(item => item.nodes))
const single = computed(() => selection.value === 'T01')
const native = computed(() => selected.value.some(item => item.codec === 'bytes'))
const ipc = computed(() => selected.value.some(item => ['uds', 'mmap'].includes(item.protocol)))
const mqtt = computed(() => selection.value === 'T10')
function installed(ids: string[]) {
  return ids.every(id => props.capabilities.variants?.some(item => item.adapter === id && item.available))
}
watch(selection, () => {
  if (!single.value) profile.value = mqtt.value ? 'mqtt-qos1' : native.value || ipc.value ? 'local' : 'controlled'
  if (native.value) {
    draft.value.placement = 'in_process'
    draft.value.workload.direction = 'java_native'
  } else {
    if (ipc.value || mqtt.value || draft.value.placement === 'in_process') draft.value.placement = 'same_host'
    if (draft.value.workload.direction === 'java_native') draft.value.workload.direction = 'cpp_to_java'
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
watch([draft, sizes, rates, devices, profile, selection], () => {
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
async function preview() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  field.value = ''
  try {
    const request: TransportRequest = JSON.parse(JSON.stringify(draft.value))
    request.workload.corpus = native.value ? 'bytes' : commands.value ? 'command' : 'alert'
    request.workload.payload_bytes = numbers(sizes.value, 'payload_bytes')
    request.workload.rate_per_second = numbers(rates.value, 'rate_per_second')
    request.workload.devices = numbers(devices.value, 'devices')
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
    form.value?.querySelector<HTMLElement>('[aria-invalid=true]')?.focus()
  }
}
</script>

<template>
  <form ref="form" @submit.prevent="preview">
    <div class="scenario">
      <strong>Транспорт · local-test</strong>
      <p v-if="native">Вызов внутри процесса агента. Отдельная JVM загружает библиотеку C++ с ABI 1.</p>
      <p v-else-if="ipc">Два процесса на одном хосте. Локальный IPC использует закрытый каталог попытки и проверяет локальные полномочия.</p>
    <p v-else-if="mqtt">Изолированный брокер и два агента на одном хосте. Выполнение подтверждает получатель команды.</p>
      <p v-else-if="!nodes">Два узла недоступны. Проверьте запуск обоих исполнителей и версии агентов.</p>
    </div>
    <p id="study-lists">Для матрицы введите размеры, скорости и число устройств через запятую в каждом поле.
      Стенд поддерживает одно имитируемое устройство. Другие значения будут исключены.</p>
    <fieldset :disabled="busy || !capabilities.operator">
      <legend>Параметры передачи</legend>
      <div class="fields">
        <label>Адаптер
          <select v-model="selection" aria-label="Адаптер">
            <option v-for="item in capabilities.variants" :key="item.adapter" :value="item.adapter" :disabled="!item.available">
              {{ item.adapter }} · {{ item.protocol.toUpperCase() }} · {{ item.codec }}
              {{ item.reason === 'adapter_not_installed' ? '· не установлен' : '' }}
            </option>
            <option value="T01+T02" :disabled="!installed(['T01', 'T02'])">T01 и T02 · сравнить JSON и Protobuf</option>
            <option value="T08+T09" :disabled="!installed(['T08', 'T09'])">T08 и T09 · JNI и FFM</option>
            <option value="T04+T06+T07" :disabled="!installed(['T04', 'T06', 'T07'])">T04, T06 и T07 · WSS и локальный IPC</option>
            <option value="T04+T06" :disabled="!installed(['T04', 'T06'])">T04 и T06 · WSS и UDS</option>
            <option value="T03+T04" :disabled="!installed(['T03', 'T04'])">T03 и T04 · сравнить JSON и Protobuf по WSS</option>
            <option value="T02+T04+T05" :disabled="!installed(['T02', 'T04', 'T05'])">T02, T04, T05 · три транспорта Protobuf</option>
            <option value="T01+T02+T03+T04+T05" :disabled="!installed(['T01', 'T02', 'T03', 'T04', 'T05'])">Сравнить все пять вариантов</option>
          </select>
        </label>
        <label>Размещение
          <select v-model="draft.placement">
            <option v-if="native" value="in_process">Вызов внутри процесса агента</option>
            <option v-else value="same_host">{{ ipc ? 'Два процесса на одном хосте' : 'Один хост' }}</option>
            <option v-if="!ipc && !native && !mqtt" value="two_hosts" :disabled="!nodes">Два изолированных узла</option>
          </select>
        </label>
        <label>Направление
          <select v-model="draft.workload.direction">
            <option v-if="native" value="java_native">Java → библиотека C++</option>
            <option v-else value="cpp_to_java">C++ → Java · тревоги</option>
            <option v-if="!native" value="java_to_cpp">Java → C++ · команды</option>
          </select>
        </label>
        <label>Профиль обмена
          <select v-model="profile">
            <option v-if="single" value="poll-v1">poll-v1 · штатный опрос</option>
            <template v-if="mqtt">
              <option v-for="qos in [0, 1, 2]" :key="qos" :value="'mqtt-qos' + qos">MQTT QoS {{ qos }}</option>
            </template>
            <option v-else-if="native || ipc" value="local">local · {{ native ? 'C ABI' : 'локальный IPC' }}</option>
            <option v-else value="controlled">controlled · управляемый</option>
            <option v-if="single" value="both">Оба профиля · парное сравнение</option>
          </select>
        </label>
        <label>Размер события, байт
          <input v-model="sizes" required
            :aria-invalid="field === 'payload_bytes'" :aria-describedby="error ? 'study-error' : undefined">
        </label>
        <label>Скорость, событий/с
          <input v-model="rates" required
            :aria-invalid="field === 'rate_per_second'" :aria-describedby="error ? 'study-error' : undefined">
        </label>
        <label>Имитируемые устройства
          <input v-model="devices" required :aria-invalid="field === 'devices'" aria-describedby="study-lists">
        </label>
        <label>Повторы
          <input v-model.number="draft.repetitions" type="number" min="1" required :aria-invalid="field === 'repetitions'" :aria-describedby="error ? 'study-error' : undefined">
        </label>
        <label>Seed данных
          <input v-model="draft.workload.seed" inputmode="numeric" required :aria-invalid="field === 'seed'" :aria-describedby="error ? 'study-error' : undefined">
        </label>
        <label>Seed порядка
          <input v-model="draft.order_seed" inputmode="numeric" required :aria-invalid="field === 'order_seed'" :aria-describedby="error ? 'study-error' : undefined">
        </label>
        <label v-for="[key, title] in timing" :key="key">{{ title }}
          <input v-model.number="draft.timing[key]" type="number" :min="key === 'measure_s' ? 1 : 0" required
            :aria-invalid="field === key" :aria-describedby="error ? 'study-error' : undefined">
        </label>
      </div>
      <p v-if="error" id="study-error" class="error" role="alert">{{ error }}</p>
    </fieldset>
    <p v-if="native">Пустой переход, массив, подготовленный буфер и пакет до четырёх элементов. Результат проверяется по эталонной сумме.</p>
    <p v-else-if="ipc">Один запрос в обработке. Предел тела Protobuf 1 МиБ. UDS использует четырёхбайтовый префикс, mmap — две очереди по 8 слотов.
      Результат подтверждает обработчик. Суммарная длительность фаз до 80 с на прогон.</p>
    <p v-else-if="commands">Одна команда за опрос. Результат возвращается при следующем опросе.
      Период poll-v1 составляет 2 с, controlled для команд — 100 мс. Учитывайте время возврата последнего результата.</p>
    <p v-else>Период опроса 2 с, до 64 событий в пачке. При скорости выше 32 событий/с очередь может расти.
      Стенд принимает тревоги от 128 до 7 600 байт. Суммарная длительность фаз до 80 с на прогон.</p>
    <div class="actions">
      <button class="primary" :disabled="busy || !capabilities.operator || !capabilities.available || (draft.placement === 'two_hosts' && !nodes || !selected.every(item => item.available))">
        {{ busy ? 'Проверка…' : 'Проверить план' }}
      </button>
    </div>
  </form>
</template>

<style scoped>
fieldset { padding: 0; border: 0; min-width: 0; margin-inline: 0 }
legend { font-weight: 650; padding: 0 0 12px }
[aria-invalid=true] { border-color: #b62032 }
.error { margin-top: 12px }
</style>
