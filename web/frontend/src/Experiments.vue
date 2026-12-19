<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { api, errorMessage } from './api'
import ExperimentReports from './ExperimentReports.vue'

type Job = { id: string; status: string; detail?: string; created_at: string; started_at?: string; updated_at?: string
  batch?: { capture: string; status: string; detail?: string }[]
  options: { mode: string; capture?: string }; artifacts?: { path: string; size: number }[] }
const lists = ref<Job[]>([])
const current = ref<Job>()
const mode = ref('score')
const files = ref<File[]>([])
const directory = ref<File[]>([])
const uploads = computed(() => [...files.value, ...directory.value])
const profile = ref('')
const input = ref('')
const capture = ref('capture')
const dataset = ref('')
const split = ref('test')
const partial = ref(false)
const repeat = ref(5)
const conditions = ref('')
const error = ref('')
const busy = ref(false)
const statuses: Record<string, string> = {
  queued: 'В очереди', running: 'Выполняется', complete: 'Готово', failed: 'Ошибка',
  cancelled: 'Отменено', interrupted: 'Прервано', cancelling: 'Выполняется отмена',
}

const now = ref(Date.now())
const active = computed(() => ['queued', 'running', 'cancelling'].includes(current.value?.status ?? ''))
const elapsed = computed(() => {
  const started = current.value?.started_at
  if (!started) return undefined
  const finish = active.value ? now.value : Date.parse(current.value?.updated_at ?? started)
  return Math.max(0, Math.round((finish - Date.parse(started)) / 1000))
})
function path(file: File) { return file.webkitRelativePath || file.name }
function endpoint(id: string, action = '') { return `/api/experiments/${id}${action}` }
watch(uploads, selectedFiles => {
  if (!selectedFiles.some(file => path(file) === input.value)) input.value = ''
})

async function refresh() {
  now.value = Date.now()
  try {
    lists.value = await api<Job[]>('/api/experiments')
    if (current.value && active.value) {
      const updated = await api<Job>(endpoint(current.value.id))
      if (updated.id === current.value?.id) {
        current.value = updated
      }
    }
  } catch (reason) { error.value = errorMessage(reason) }
}

let poll: number
onMounted(() => { void refresh(); poll = window.setInterval(refresh, 1500) })
onUnmounted(() => window.clearInterval(poll))

async function submit() {
  error.value = ''
  busy.value = true
  try {
    const selectedFiles = uploads.value
    const parameters = { mode: mode.value, input: input.value || (selectedFiles[0] && path(selectedFiles[0])),
      capture: capture.value, profile: profile.value || undefined, dataset: dataset.value, split: split.value,
      allow_partial: partial.value, repeat: repeat.value, conditions: conditions.value }
    const form = new FormData()
    form.set('options', JSON.stringify(parameters))
    for (const file of selectedFiles) {
      form.append('file', file, file.name)
      form.append('path', path(file))
    }
    const record = await api<Job>('/api/experiments', { method: 'POST', body: form })
    await open(record.id)
    await refresh()
  } catch (reason) { error.value = errorMessage(reason) }
  finally { busy.value = false }
}

let selection = 0

async function open(id: string) {
  const requested = ++selection
  error.value = ''
  try {
    const job = await api<Job>(endpoint(id))
    if (requested === selection) current.value = job
  } catch (reason) { error.value = errorMessage(reason) }
}

async function action(method: string, suffix: string) {
  if (!current.value) return
  try {
    const id = current.value.id
    const requested = selection
    const result = await api<Job>(endpoint(id, suffix), { method })
    if (requested !== selection) return
    if (suffix === '/retry') {
      await open(result.id)
    } else if (method === 'DELETE') {
      current.value = undefined
    } else {
      await open(id)
    }
    await refresh()
  } catch (reason) { error.value = errorMessage(reason) }
}

</script>

<template>
  <section class="panel">
    <h2>Эксперименты</h2>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <form @submit.prevent="submit">
      <div class="fields">
        <label>Сценарий
          <select v-model="mode">
            <option value="score">Один PCAP</option><option value="dataset">Датасет и разметка</option>
            <option value="benchmark">Производительность</option><option value="import">Импорт готовых отчётов</option>
          </select>
        </label>
        <label>Файлы <input type="file" multiple @change="files = Array.from(($event.target as HTMLInputElement).files ?? [])"></label>
        <label>Каталог с относительными путями <input type="file" webkitdirectory multiple
          @change="directory = Array.from(($event.target as HTMLInputElement).files ?? [])"></label>
        <label v-if="mode !== 'import'">Входной файл
          <select v-model="input"><option value="">Первый файл</option>
            <option v-for="file in uploads" :key="path(file)" :value="path(file)">{{ path(file) }}</option>
          </select>
        </label>
        <label v-if="mode !== 'import'">Каталог загруженного профиля <input v-model="profile" placeholder="Профиль сервера"></label>
        <label v-if="mode === 'score' || mode === 'benchmark'">Идентификатор захвата <input v-model="capture" required maxlength="64"></label>
        <template v-if="mode === 'dataset'">
          <label>Датасет <input v-model="dataset" required></label>
          <label>Выборка <select v-model="split"><option>test</option><option>validation</option><option>train</option></select></label>
          <label class="inline"><input v-model="partial" type="checkbox"> Явно принять частичный результат</label>
        </template>
        <template v-if="mode === 'benchmark'">
          <label>Повторы <input v-model.number="repeat" type="number" min="2" max="15" required></label>
          <label>Условия <input v-model="conditions" maxlength="256"></label>
        </template>
      </div>
      <button :disabled="busy || !uploads.length">{{ mode === 'import' ? 'Открыть отчёты' : 'Запустить эксперимент' }}</button>
    </form>
  </section>
  <section class="panel">
    <h2>История запусков</h2>
    <p v-if="!lists.length">Запусков пока нет.</p>
    <ul v-else><li v-for="job in lists" :key="job.id">
      <button @click="open(job.id)">{{ job.options.mode }} · {{ statuses[job.status] }} · {{ job.created_at }}</button>
    </li></ul>
  </section>
  <section v-if="current" class="panel">
    <h2>Результат {{ statuses[current.status] }}</h2>
    <p role="status">{{ current.detail }}</p>
    <p>{{ current.id }} · {{ current.created_at }}<span v-if="elapsed !== undefined"> · {{ elapsed }} с</span></p>
    <ul v-if="current.batch?.length">
      <li v-for="capture in current.batch" :key="capture.capture">
        {{ capture.capture }} · {{ statuses[capture.status] }} {{ capture.detail }}
      </li>
    </ul>
    <button v-if="active" :disabled="current.status === 'cancelling'" @click="action('POST', '/cancel')">Отменить задание</button>
    <template v-else>
      <button v-if="current.options.mode !== 'import' && current.status !== 'complete'"
              @click="action('POST', '/retry')">Продолжить или повторить</button>
      <button @click="action('DELETE', '')">Удалить задание</button>
    </template>
    <ExperimentReports :key="current.id" :job-id="current.id" :active="active" :files="current.artifacts ?? []" />
  </section>
</template>
