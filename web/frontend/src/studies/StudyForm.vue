<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { api, HttpError, json } from '../api'
import { explain, root, type Capabilities, type Preview, type Request } from './studies'

const props = defineProps<{ capabilities: Capabilities, example: Request }>()
const emit = defineEmits<{ checked: [request: Request, preview: Preview], change: [] }>()
const draft = ref<Request>(JSON.parse(JSON.stringify(props.example)))
const form = ref<HTMLFormElement>()
const busy = ref(false)
const field = ref('')
const error = ref('')
const timing = [
  ['warmup_s', 'Прогрев, с'], ['measure_s', 'Измерение, с'],
  ['drain_s', 'Ожидание подтверждений, с'], ['cooldown_s', 'Пауза после прогона, с'],
] as const
watch(draft, () => {
  error.value = ''
  field.value = ''
  emit('change')
}, { deep: true })

async function preview() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  field.value = ''
  try {
    const request = JSON.parse(JSON.stringify(draft.value))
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
      <strong>Транспорт · Один хост · local-test</strong>
      <p>C++ → Java по HTTPS с mTLS. Формат JSON, события тревог, одно устройство. Обработка тестовая. Правила Firewall не меняются.</p>
    </div>
    <fieldset :disabled="busy || !capabilities.operator">
      <legend>Параметры T01</legend>
      <div class="fields">
        <label>Профиль обмена
          <select v-model="draft.variants[0].profile">
            <option value="poll-v1">poll-v1 · штатный опрос</option>
            <option value="controlled">controlled · управляемый</option>
          </select>
        </label>
        <label>Размер события, байт
          <input v-model.number="draft.workload.payload_bytes[0]" type="number" required min="0"
            :aria-invalid="field === 'payload_bytes'" :aria-describedby="error ? 'study-error' : undefined">
        </label>
        <label>Скорость, событий/с
          <input v-model.number="draft.workload.rate_per_second[0]" type="number" min="1" required
            :aria-invalid="field === 'rate_per_second'" :aria-describedby="error ? 'study-error' : undefined">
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
    <p>Период опроса 2 с, до 64 событий в пачке. При скорости выше 32 событий/с очередь может расти.
      Стенд принимает тревоги от 128 до 7 600 байт. Суммарная длительность фаз до 80 с на прогон.</p>
    <div class="actions">
      <button class="primary" :disabled="busy || !capabilities.operator || !capabilities.available">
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
