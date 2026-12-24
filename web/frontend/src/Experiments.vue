<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { api, errorMessage } from './api'
import Icon from './Icon.vue'
import { localTime } from './format'
import StudyPanel from './studies/StudyPanel.vue'
import ExperimentReports from './ExperimentReports.vue'
import DatasetComparison from './DatasetComparison.vue'
import DatasetResearchResults from './DatasetResearchResults.vue'
import type { DatasetJob, DatasetSource, Detector } from './datasetComparison'
import { modeNames, type FirewallMode } from './device'

type Job = DatasetJob & { detail?: string; started_at?: string; updated_at?: string
  batch?: { capture: string; status: string; detail?: string }[]
  options: { mode: string; capture?: string }; artifacts?: { path: string; size: number }[] }
const scenarios: Record<string, { name: string; hint: string }> = {
  score: { name: 'Один PCAP', hint: 'Загрузите файл PCAP, чтобы увидеть оценки детекторов и найти пакеты, вызвавшие тревогу.' },
  dataset: { name: 'Датасет и разметка', hint: 'Загрузите манифест, захваты и разметку. Выберите манифест в качестве входного файла.' },
  benchmark: { name: 'Производительность', hint: 'Выберите файл PCAP и число повторов. В отчёте можно сравнить скорость обработки и результаты запусков.' },
  import: { name: 'Импорт готовых отчётов', hint: 'Загрузите JSON или JSONL. Для перехода между связанными отчётами выберите весь каталог.' },
}
type View = 'files' | 'interaction' | 'firewall'
type FirewallStand = { stand: string; device_id: string; build_sha256: string; transport: string; active_transport: string;
  mode: FirewallMode | 'unknown'; trusted: boolean; ready: boolean }
const props = defineProps<{ deviceId: string }>()
const emit = defineEmits<{ openFirewall: [deviceId: string] }>()
const view = ref<View>(new URLSearchParams(location.search).has('study') ? 'interaction' : 'files')
const stand = ref<FirewallStand>()
const standError = ref('')

async function loadStand(id: string) {
  try {
    const result = await api<FirewallStand>('/api/devices/' + encodeURIComponent(id) + '/firewall-stand')
    if (props.deviceId === id) { stand.value = result; standError.value = '' }
  } catch (reason) {
    if (props.deviceId === id) standError.value = errorMessage(reason)
  }
}

watch(() => props.deviceId, id => {
  stand.value = undefined
  if (view.value === 'firewall') switchMode('files')
  if (id) void loadStand(id)
}, { immediate: true })

function switchMode(mode: View) {
  if (view.value === mode) return
  view.value = mode
  const url = new URL(location.href)
  if (mode === 'interaction') url.searchParams.set('study', 'new')
  else url.searchParams.delete('study')
  if (mode === 'files') void refresh()
  if (mode === 'firewall') void loadStand(props.deviceId)
  history.replaceState(null, '', url)
}
const resultHeading = ref<HTMLHeadingElement>()
const lists = ref<Job[]>([])
const current = ref<Job>()
const fileView = ref<'experiments' | 'comparison' | 'research'>('experiments')
const comparisonStarted = ref(false)
const detector = ref<Detector>('pst')
watch(fileView, next => { if (next === 'comparison') comparisonStarted.value = true })
const initialReport = ref('')
const initialDetails = ref<DatasetSource['detailFilters']>()
const reportSelection = ref(0)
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
  if (view.value === 'interaction') return
  if (view.value === 'firewall') { await loadStand(props.deviceId); return }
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

async function open(id: string, report = '', detailFilters?: DatasetSource['detailFilters']) {
  const requested = ++selection
  error.value = ''
  try {
    const job = await api<Job>(endpoint(id))
    if (requested !== selection) return
    initialReport.value = report
    initialDetails.value = detailFilters
    if (report) ++reportSelection.value
    current.value = job
    await nextTick()
    resultHeading.value?.focus()
  } catch (reason) { if (requested === selection) error.value = errorMessage(reason) }
}

function openSource(source: DatasetSource) {
  fileView.value = 'experiments'
  void open(source.job, source.path, source.detailFilters)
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
  <div class="section-tabs" role="group" aria-label="Вид эксперимента">
    <button :aria-pressed="view === 'files'" @click="switchMode('files')">Файловые эксперименты</button>
    <button :aria-pressed="view === 'interaction'" @click="switchMode('interaction')">Java и C++</button>
    <button v-if="stand" :aria-pressed="view === 'firewall'" @click="switchMode('firewall')">Стенд Firewall</button>
  </div>
  <StudyPanel v-if="view === 'interaction'" />
  <section v-if="view === 'firewall' && stand" class="panel firewall-stand">
    <h2>Стенд Firewall</h2>
    <dl>
      <dt>ВМ</dt><dd>{{ stand.stand }}</dd>
      <dt>Устройство</dt><dd>{{ stand.device_id }}</dd>
      <dt>Сборка, SHA-256</dt><dd><code>{{ stand.build_sha256 }}</code></dd>
      <dt>Профиль обмена</dt><dd>{{ stand.transport }}</dd>
      <dt>Активный путь</dt><dd>{{ stand.active_transport || '—' }}</dd>
      <dt>Режим</dt><dd>{{ stand.mode === 'unknown' ? 'Не подтверждён' : modeNames[stand.mode] }}</dd>
      <dt>Доверенная связь</dt><dd>{{ stand.trusted ? 'Подтверждена' : 'Недоступна' }}</dd>
    </dl>
    <p v-if="standError" role="alert" class="error">{{ standError }}</p>
    <button class="primary" :disabled="!stand.ready || !!standError" @click="emit('openFirewall', stand.device_id)">Открыть управление Firewall</button>
  </section>
  <div v-if="view === 'files'" class="section-tabs" role="group" aria-label="Работа с файловыми экспериментами">
    <button :aria-pressed="fileView === 'experiments'"
      @click="fileView = 'experiments'">Запуски и отчёты</button>
    <button :aria-pressed="fileView === 'comparison'"
      @click="fileView = 'comparison'">Сравнение отчётов</button>
    <button :aria-pressed="fileView === 'research'" @click="fileView = 'research'">Перенос и пороги</button>
  </div>
  <div v-if="comparisonStarted" v-show="view === 'files' && fileView === 'comparison'">
    <DatasetComparison v-model:detector="detector" :jobs="lists"
      :visible="view === 'files' && fileView === 'comparison'" @open="openSource" />
  </div>
  <section v-if="view === 'files' && fileView === 'research'" class="panel">
    <h2>Перенос профилей и подбор порогов</h2>
    <p>Откройте готовый отчёт расчёта. Валидация и тест отображаются отдельно.</p>
    <label class="research-detector">Детектор
      <select v-model="detector"><option value="pst">PST</option><option value="som">SOM</option></select>
    </label>
    <DatasetResearchResults :jobs="lists" :detector="detector" @open="openSource" />
  </section>
  <div v-show="view === 'files' && fileView === 'experiments'" class="experiment-layout">
    <section class="panel">
      <h2>Новый эксперимент</h2>
      <p v-if="error" role="alert" class="error">{{ error }}</p>
      <form @submit.prevent="submit">
        <div class="scenario">
          <label>Сценарий
            <select v-model="mode">
              <option v-for="(scenario, id) in scenarios" :key="id" :value="id">{{ scenario.name }}</option>
            </select>
          </label>
          <p>{{ scenarios[mode].hint }}</p>
        </div>
        <div class="fields">
          <label>Файлы <input type="file" multiple @change="files = Array.from(($event.target as HTMLInputElement).files ?? [])"></label>
          <label>Каталог с относительными путями <input type="file" webkitdirectory multiple
            @change="directory = Array.from(($event.target as HTMLInputElement).files ?? [])"></label>
        </div>
        <div v-if="mode !== 'import'" class="fields">
          <label>Входной файл
            <select v-model="input"><option value="">Первый файл</option>
              <option v-for="file in uploads" :key="path(file)" :value="path(file)">{{ path(file) }}</option>
            </select>
          </label>
          <label>Каталог загруженного профиля <input v-model="profile" placeholder="Профиль сервера"></label>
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
        <div class="actions">
          <button class="primary" :disabled="busy || !uploads.length">
            <Icon name="play" :size="16" />{{ busy ? 'Загрузка…' : mode === 'import' ? 'Открыть отчёты' : 'Запустить эксперимент' }}
          </button>
          <span class="muted">{{ uploads.length ? 'Выбрано файлов · ' + uploads.length : 'Выберите файлы или каталог' }}</span>
        </div>
      </form>
    </section>
    <section class="panel">
      <div class="panel-title"><h2>История запусков</h2><span class="tag">{{ lists.length }}</span></div>
      <div v-if="!lists.length" class="empty">
        <Icon name="experiments" :size="32" />
        <b>Запусков пока нет.</b>
        <span>Здесь появятся результаты экспериментов и загруженные отчёты.</span>
      </div>
      <ul v-else class="history"><li v-for="job in lists" :key="job.id">
        <button :aria-pressed="current?.id === job.id" @click="open(job.id)">
          <span>{{ scenarios[job.options.mode]?.name ?? job.options.mode }}
            <small>{{ job.options.mode }} · {{ localTime(job.created_at) }}</small>
          </span>
          <span class="tag" :class="job.status">{{ statuses[job.status] }}</span>
        </button>
      </li></ul>
    </section>
  </div>
  <section v-if="current" v-show="view === 'files' && fileView === 'experiments'" class="panel report">
    <h2 ref="resultHeading" tabindex="-1">Результат <span class="tag" :class="current.status">{{ statuses[current.status] }}</span></h2>
    <p v-if="current.detail" role="status" :class="{ error: current.status === 'failed' }">{{ current.detail }}</p>
    <p>{{ localTime(current.created_at) }}<span v-if="elapsed !== undefined"> · {{ elapsed }} с</span> · <code>{{ current.id }}</code></p>
    <ul v-if="current.batch?.length">
      <li v-for="capture in current.batch" :key="capture.capture">
        {{ capture.capture }} · {{ statuses[capture.status] }} {{ capture.detail }}
      </li>
    </ul>
    <div class="actions">
      <button v-if="active" :disabled="current.status === 'cancelling'" @click="action('POST', '/cancel')">Отменить задание</button>
      <template v-else>
        <button v-if="current.options.mode !== 'import' && current.status !== 'complete'"
                @click="action('POST', '/retry')">Продолжить или повторить</button>
        <button class="danger" @click="action('DELETE', '')">Удалить задание</button>
      </template>
    </div>
    <ExperimentReports :key="current.id + ':' + reportSelection" :job-id="current.id" :active="active"
      :files="current.artifacts ?? []" :initial-report="initialReport" :initial-details="initialDetails" />
  </section>
</template>

<style scoped>
.firewall-stand code { overflow-wrap: anywhere; }
</style>

<style scoped>
.research-detector { width: min(100%, 12rem) }
</style>
