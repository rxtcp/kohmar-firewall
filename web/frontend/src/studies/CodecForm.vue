<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { api, HttpError, json } from '../api'
import { explain, root, type CodecCatalog, type CodecRequest, type Preview } from './studies'

const props = defineProps<{ catalog: CodecCatalog, example: CodecRequest, operator: boolean }>()
const emit = defineEmits<{ checked: [request: CodecRequest, preview: Preview], change: [] }>()
const titles: Record<string, string> = {
  K01: 'JSON', K02: 'Protocol Buffers', K03: 'MessagePack', K04: 'CBOR', K05: 'FlatBuffers', K06: 'Cap’n Proto',
  K07: 'Двоичный формат v1',
}
const dependencies: Record<string, string> = {
  K01: 'benchmark_codec и Jackson',
  K02: 'benchmark_codec_pb, libprotobuf и protobuf-java.jar',
  K03: 'benchmark_codec_msgpack и msgpack-core.jar',
  K04: 'benchmark_codec_cbor и cbor.jar',
  K05: 'benchmark_codec_flatbuffers и flatbuffers-java.jar',
  K06: 'benchmark_codec_capnp и Cap’n Proto runtime.jar',
  K07: 'benchmark_codec_binary и benchmark-agent.jar',
}
const corpora = [
  ['alert', 'Тревога'], ['snapshot', 'Снимок устройства'], ['command', 'Команда'],
  ['command_result', 'Результат команды'], ['policy', 'Правило политики'], ['som', 'Ячейка SOM'],
  ['bytes', 'Однородные байтовые данные'], ['empty', 'Пустое тело'],
]
const draft = ref<CodecRequest>(JSON.parse(JSON.stringify(props.example)))
const pairIds = ['K01', 'K02']
const initialIds = draft.value.variants.map(item => item.adapter)
const original = computed(() => initialIds.map(id => props.catalog.formats.find(item => item.id === id))
  .filter(item => item !== undefined))
const matches = (ids: string[]) => ids.length === initialIds.length && ids.every((id, index) => id === initialIds[index])
function initialSelection() {
  if (initialIds.length === 1) return initialIds[0]
  if (matches(props.catalog.formats.map(item => item.id))) return 'all'
  if (matches(pairIds)) return 'paired'
  return 'original'
}
const selection = initialSelection()
const format = ref(selection)
const sizes = ref(draft.value.workload.payload_bytes.join(', '))
const pair = computed(() => props.catalog.formats.filter(item => pairIds.includes(item.id)))
const selected = computed(() => {
  if (format.value === 'paired') return pair.value
  if (format.value === 'all') return props.catalog.formats
  if (format.value === 'original') return original.value
  return props.catalog.formats.filter(item => item.id === format.value)
})
const paired = computed(() => pair.value.length === 2 && props.catalog.paired.available && pair.value.every(item => item.available))
const all = computed(() => props.catalog.formats.length > pairIds.length && props.catalog.formats.every(item => item.available))
const available = computed(() => format.value === 'paired' ? paired.value :
  selected.value.length > 0 && selected.value.every(item => item.available))
const busy = ref(false)
const field = ref('')
const error = ref('')
const form = ref<HTMLFormElement>()

watch(() => draft.value.workload.corpus, corpus => {
  sizes.value = corpus === 'empty' ? '0' : corpus === 'bytes' ? '64, 256, 1024, 4096, 65536' : '256'
})
watch([draft, sizes, format], () => {
  field.value = ''
  error.value = ''
  emit('change')
}, { deep: true })

async function preview() {
  if (busy.value || !available.value) return
  busy.value = true
  try {
    const input: CodecRequest = JSON.parse(JSON.stringify(draft.value))
    input.variants = selected.value.map(item => ({ adapter: item.id, codec: item.codec, profile: 'materialized-v1' }))
    const values = sizes.value.split(',').map(value => value.trim())
    if (values.some(value => !/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))))
      throw new HttpError(400, '', 'invalid', 'payload_bytes')
    input.workload.payload_bytes = values.map(Number)
    const result = await api<Preview>(root + '/preview', json(input))
    emit('checked', input, result)
  } catch (reason) {
    const key = reason instanceof HttpError ? reason.field?.split('/').filter(k => !/^\d+$/.test(k)).pop() : ''
    field.value = key ?? ''
    error.value = key === 'payload_bytes' ? 'Проверьте размеры и повторы значений. Для структур нужно от 128 до 65 536 байт.' : explain(reason)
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
      <strong>Сериализация · один хост · без сети</strong>
      <p>Java и C++ отдельно записывают объект и читают файл другой стороны. Время подготовки и открытия файлов измерители исключают.</p>
    </div>
    <fieldset :disabled="busy || !operator">
      <legend>Параметры сериализации</legend>
      <div class="fields">
        <label>Формат данных
          <select v-model="format">
            <option v-for="item in catalog.formats" :key="item.id" :value="item.id" :disabled="!item.available">
              {{ item.id }} · {{ titles[item.id] ?? item.codec.toUpperCase() }}
            </option>
            <option v-if="pair.length === 2" value="paired" :disabled="!paired">
              K01 + K02 · парное сравнение
            </option>
            <option v-if="catalog.formats.length > pairIds.length" value="all" :disabled="!all">Все форматы</option>
            <option v-if="selection === 'original'" value="original">Форматы исходного исследования</option>
          </select>
        </label>
        <label>Набор данных
          <select v-model="draft.workload.corpus">
            <option v-for="[value, name] in corpora" :value="value" :key="value">{{ name }}</option>
          </select>
        </label>
        <label>Размер содержимого, байт
          <input v-model="sizes" required :aria-invalid="field === 'payload_bytes'" aria-describedby="codec-size codec-error">
        </label>
        <label>Повторы
          <input v-model.number="draft.repetitions" type="number" min="1" max="16" required :aria-invalid="field === 'repetitions'">
        </label>
        <label>Seed данных
          <input v-model="draft.workload.seed" inputmode="numeric" required :aria-invalid="field === 'seed'">
        </label>
        <label>Seed порядка
          <input v-model="draft.order_seed" inputmode="numeric" required :aria-invalid="field === 'order_seed'">
        </label>
      </div>
      <p id="codec-size">Размеры через запятую. Для пустого тела укажите 0, для байтов от 0 до 65 536, для структур от 128 до 65 536. До 16 прогонов с повторами.</p>
      <p v-if="error" id="codec-error" role="alert" class="error">{{ error }}</p>
    </fieldset>
    <p v-if="!available" role="status">Кодек недоступен на этом стенде.</p>
    <p v-for="item in catalog.formats.filter(item => !item.available)" :key="item.id">
      {{ item.id }} · проверьте {{ dependencies[item.id] }}
      и сборку benchmark-agent.jar.
    </p>
    <p>В каждом измерителе один первый вызов, прогрев от 1 с и девять блоков на операцию. Каждый повтор запускает новые процессы.</p>
    <div class="actions">
      <button class="primary" :disabled="busy || !available || !operator">{{ busy ? 'Проверка…' : 'Проверить план' }}</button>
      <slot name="actions" />
    </div>
  </form>
</template>
