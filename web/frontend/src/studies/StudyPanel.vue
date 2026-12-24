<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { api, json } from '../api'
import { active, create, explain, pageSize, path, root, start, type Capabilities, type Exchange,
  type Origin, type Preview, type Request, type Run, type Study, type VariantResult } from './studies'
import { useStudy } from './useStudy'
import CodecForm from './CodecForm.vue'
import StudyArchivePanel from './StudyArchivePanel.vue'
import StudyComparison from './StudyComparison.vue'
import StudyForm from './StudyForm.vue'
import StudyHistory from './StudyHistory.vue'
import StudyLive from './StudyLive.vue'
import StudyPreview from './StudyPreview.vue'
import StudyResult from './StudyResult.vue'
import StudySetupAside from './StudySetupAside.vue'
import StudyStatus from './StudyStatus.vue'
import StudyVariantResults from './StudyVariantResults.vue'

const stand = ref<Capabilities>()
const origin = ref<Origin>()
const imported = ref<Request>()
const level = ref<'transport' | 'codec'>('transport')
function changeLevel(value: 'transport' | 'codec') {
  level.value = value
  checked.value = undefined
  warning.value = ''
}
const checked = ref<{ request: Request, plan: Preview, createKey: string, startKey: string }>()
const { selected, card, rows, runs, runPage, runOffset, runVariant, offset, loading, connected, error, select, historyPage, refresh } = useStudy()
const busy = ref(false)
const warning = ref('')
const title = ref<HTMLElement>()
const historySection = ref<HTMLElement>()
const runsHeading = ref<HTMLElement>()
const comparison = ref<Study[]>([])
const exchange = ref<Exchange>()
const formVersion = ref(0)
const variant = ref<VariantResult>()
const view = ref<'setup' | 'progress' | 'results'>('setup')
const allowed = computed(() => stand.value && stand.value.reason !== 'stand_forbidden')
const terminal = (status: string) => ['complete', 'failed', 'cancelled'].includes(status)
const canLaunch = computed(() => Boolean(stand.value?.operator && checked.value?.plan.available && !busy.value))
const transportResults = computed(() => card.value?.request.level === 'transport' && card.value.request.placement !== 'in_process')
const diagram = computed(() => {
  const request = checked.value?.plan.plan.parameters
  if (request?.level !== 'transport') return exchange.value
  const direction = request.workload.direction
  const message = { command: 'Команда', alert: 'Тревога', snapshot: 'Телеметрия', empty: 'Фоновый обмен', bytes: 'Вызов' }
  return { direction, message: message[request.workload.corpus as keyof typeof message] ?? 'Сообщение',
    formats: [...new Set(request.variants.map(item => item.codec))] }
})

watch(card, (study, previous) => {
  if (study && terminal(study.status) && !terminal(previous?.status ?? '') && view.value === 'progress') view.value = 'results'
})

async function openStudy(id: string) {
  variant.value = undefined
  view.value = 'progress'
  await select(id)
}

async function filterRuns(item?: VariantResult) {
  variant.value = item
  await runPage(0, item?.id ?? '')
  await nextTick()
  runsHeading.value?.focus()
}

function toggleComparison(study: Study) {
  if (comparison.value.some(item => item.id === study.id)) {
    comparison.value = comparison.value.filter(item => item.id !== study.id)
  } else if (comparison.value.length < 9) comparison.value.push(study)
}

async function openComparisonAttempt(study: string, runId: string, attempt: string) {
  if (busy.value) return
  busy.value = true
  warning.value = ''
  try {
    const run = await api<Run>(path(study) + '/runs/' + encodeURIComponent(runId))
    await openStudy(study)
    if (selected.value !== study) return
    view.value = 'results'
    await runPage(Math.floor(run.ordinal / pageSize) * pageSize)
    await nextTick()
    if (selected.value === study) {
      const entry = document.getElementById('run-' + runId) as HTMLDetailsElement | null
      if (entry) entry.open = true
      document.getElementById('attempt-' + attempt)?.focus()
    }
  } catch (reason) { warning.value = explain(reason) }
  finally { busy.value = false }
}

async function load() {
  warning.value = ''
  const query = new URLSearchParams(location.search).get('study')
  if (query && query !== 'new' && !selected.value) void openStudy(query)
  try {
    stand.value = await api<Capabilities>(root + '/capabilities')
    if (stand.value.reason === 'stand_forbidden') return
    await historyPage()
  } catch (reason) { warning.value = explain(reason) }
}
onMounted(load)

function preview(request: Request, plan: Preview) {
  checked.value = { request, plan, createKey: crypto.randomUUID(), startKey: crypto.randomUUID() }
  warning.value = ''
}
async function launch() {
  const command = checked.value
  if (!command || !canLaunch.value) return
  busy.value = true
  warning.value = ''
  try {
    const draft = await create(command.request, command.createKey, command.plan, origin.value)
    const result = await start(draft, command.plan, command.startKey)
    checked.value = undefined
    await openStudy(result.id)
    await historyPage(0)
  } catch (reason) { warning.value = explain(reason) }
  finally { busy.value = false }
}

async function control(action: 'pause' | 'resume' | 'cancel') {
  if (!selected.value || busy.value) return
  busy.value = true
  warning.value = ''
  const id = selected.value
  try {
    await api<Study>(path(id) + '/' + action, { method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() } })
    if (selected.value === id) await refresh(id, true)
  } catch (reason) { warning.value = explain(reason) }
  finally { busy.value = false }
}
async function copy(relation: Origin['relation']) {
  const study = card.value
  if (!study || busy.value) return
  busy.value = true
  try {
    await reset()
    level.value = study.request.level
    origin.value = { study, relation }
    if (relation === 'reproduce') {
      const plan = await api<Preview>(root + '/preview', json(study.request))
      preview(study.request, plan)
    }
  } catch (reason) { warning.value = explain(reason) }
  finally { busy.value = false }
}
async function reset() {
  level.value = card.value?.request.level ?? 'transport'
  origin.value = undefined
  imported.value = undefined
  checked.value = undefined
  exchange.value = undefined
  formVersion.value++
  variant.value = undefined
  warning.value = ''
  view.value = 'setup'
  await select('')
  await nextTick()
  title.value?.focus()
}

async function prepareArchive(request: Request) {
  if (busy.value) return
  await reset()
  level.value = request.level
  imported.value = request
  busy.value = true
  try { preview(request, await api<Preview>(root + '/preview', json(request))) }
  catch (reason) { warning.value = explain(reason) }
  finally { busy.value = false }
}
</script>

<template>
  <div class="study-workspace">
    <header class="study-header">
      <div>
        <h2 tabindex="-1" ref="title">Связь Java и C++</h2>
      </div>
      <div v-if="allowed && stand" class="actions">
        <span v-if="stand.stands?.length" class="muted">{{ stand.stands.join(', ') }}</span>
        <span class="stand-status" :class="{ ready: stand.available }">{{ stand.available ? 'Агенты готовы' : 'Агенты недоступны' }}</span>
        <span v-if="!stand.operator" class="muted">Только просмотр</span>
        <button v-if="!stand.available" @click="load">Проверить стенд</button>
        <button @click="historySection?.focus()">История</button>
        <button v-if="selected || origin" :disabled="busy" @click="reset">Новое исследование</button>
      </div>
    </header>
    <p v-if="warning" class="error" role="alert">{{ warning }}</p>
    <p v-if="stand?.reason === 'stand_forbidden'" role="status">Нет разрешённых стендов. Обратитесь к администратору.</p>
    <template v-else>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button v-if="error || (!stand && warning)" class="retry" @click="selected ? openStudy(selected) : load()">Повторить запрос</button>
      <p v-if="!stand && !warning" role="status">Проверка стенда…</p>
      <div v-if="allowed" class="study-tabs" role="group" aria-label="Этап исследования">
        <button :aria-pressed="view === 'setup'" @click="view = 'setup'">Настройка</button>
        <button :aria-pressed="view === 'progress'" :disabled="!selected" @click="view = 'progress'">Ход прогона</button>
        <button :aria-pressed="view === 'results'" :disabled="!selected" @click="view = 'results'">Результаты</button>
      </div>
      <div v-if="allowed && stand?.example" v-show="view === 'setup'" class="setup-view">
        <section class="panel setup-form">
          <h3>Параметры исследования</h3>
          <p v-if="origin?.relation === 'derive'">Измените параметры исследования {{ origin.study.id }} и проверьте отличия.</p>
          <div class="level-switch" v-if="stand.codecs && !origin" role="group" aria-label="Уровень исследования">
            <button :disabled="busy" :aria-pressed="level === 'transport'" @click="changeLevel('transport')">Передача</button>
            <button :disabled="busy" :aria-pressed="level === 'codec'" @click="changeLevel('codec')">Сериализация</button>
          </div>
          <CodecForm v-if="origin?.relation !== 'reproduce' && level === 'codec' && stand.codecs"
            :key="'codec-' + formVersion + ':' + (origin?.study.id ?? imported?.order_seed ?? '')" :catalog="stand.codecs"
            :example="imported?.level === 'codec' ? imported : origin?.study.request.level === 'codec' ? origin.study.request : stand.codecs.example"
            :operator="stand.operator" @checked="preview" @change="checked = undefined">
            <template #actions>
              <button v-if="!checked" type="button" disabled>Запустить исследование</button>
            </template>
          </CodecForm>
          <StudyForm v-else-if="origin?.relation !== 'reproduce'"
            :key="'transport-' + formVersion + ':' + (origin?.study.id ?? imported?.order_seed ?? '')"
            :example="imported?.level === 'transport' ? imported : origin?.study.request.level === 'transport' ? origin.study.request : stand.example"
            :capabilities="stand" @checked="preview" @change="checked = undefined" @exchange="exchange = $event">
            <template #actions>
              <button v-if="!checked" type="button" disabled>Запустить исследование</button>
            </template>
          </StudyForm>
          <StudyPreview v-if="checked" :key="checked.createKey" :plan="checked.plan" :origin="origin">
            <button class="primary" :disabled="!canLaunch" @click="launch">{{ busy ? 'Запуск…' : 'Запустить исследование' }}</button>
          </StudyPreview>
        </section>
        <StudySetupAside :level="level" :exchange="diagram" :plan="checked?.plan" />
      </div>
      <p v-if="selected && !card && !error" role="status">Загрузка исследования…</p>
      <template v-if="card">
        <StudyStatus v-if="view !== 'setup'" :key="card.id" :card="card" :busy="busy" :operator="stand?.operator ?? false"
          @control="control" @copy="copy" />
        <StudyLive v-show="view === 'progress'" :key="card.id" :card="card" :connected="connected" />
        <div v-if="view === 'results'" class="study-results">
          <StudyVariantResults v-if="transportResults" :key="card.id" :study="card" :filter="runVariant" @filter="filterRuns" />
          <section class="run-list panel">
            <div class="panel-title">
              <h3 tabindex="-1" ref="runsHeading">{{ variant ? 'Прогоны · ' + variant.variant.adapter + ' · ' + variant.variant.profile : 'Прогоны' }}</h3>
              <button v-if="runVariant" @click="filterRuns()">Все прогоны</button>
            </div>
            <StudyResult v-if="runs.length" :key="card.id + ':' + runVariant" :id="selected" :runs="runs"
              :offset="runOffset" :total="variant?.total ?? card.total" @page="runPage" />
            <p v-else role="status">{{ active(card.status) ? 'Принятые прогоны появятся по мере завершения.' : 'Загружаем прогоны…' }}</p>
          </section>
        </div>
      </template>
      <div v-if="allowed" class="study-history" tabindex="-1" ref="historySection">
        <StudyHistory :rows="rows" :offset="offset" :selected="selected" :busy="busy" :loading="loading"
          :comparison="comparison.map(study => study.id)" @select="openStudy" @page="historyPage" @compare="toggleComparison" />
        <div v-if="stand?.operator" class="panel">
          <StudyArchivePanel @prepare="prepareArchive" />
        </div>
        <div v-if="comparison.length" class="panel">
          <StudyComparison :studies="comparison" @remove="toggleComparison" @open-study="openStudy" @open-attempt="openComparisonAttempt" />
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.study-workspace {
  --study-accent: var(--comparison-control);
  --study-teal: var(--comparison-candidate);
  --blue: var(--study-accent);
  display: grid;
  gap: var(--gap);
  padding-top: .4rem;
  min-width: 0;
}
.study-header { display: flex; justify-content: space-between; align-items: end; flex-wrap: wrap; gap: 1rem }
.study-header h2 { font-size: clamp(1.6rem, 4vw, 2.45rem); margin-top: .25rem }
.stand-status { font-size: .88rem; font-weight: 650; white-space: nowrap }
.stand-status::before { content: ''; display: inline-block; width: .6rem; height: .6rem; border-radius: 50%; background: #a74529; margin-right: .45rem }
.stand-status.ready::before { background: #218557 }
.retry { justify-self: start }
.study-tabs, .level-switch { display: flex; flex-wrap: wrap; gap: .3rem }
.study-tabs { border-bottom: 1px solid var(--border) }
.study-tabs button { border: 0; border-bottom: 3px solid transparent; border-radius: 0; background: transparent; padding: .65rem clamp(.45rem, 1.7vw, 1.1rem) }
.study-tabs button[aria-pressed=true] { color: var(--study-accent); border-bottom-color: currentColor; font-weight: 700 }
.level-switch button[aria-pressed=true] { border-color: var(--study-accent); color: white; background: var(--study-accent) }
.setup-view { display: grid; grid-template-columns: minmax(0, 1.65fr) minmax(0, 1fr); align-items: start; gap: var(--gap) }
.setup-form :deep(.fields) { grid-template-columns: repeat(2, minmax(0, 1fr)) }
.setup-form :deep(.scenario) { padding: 1rem; background: #eef5f1; border-radius: 8px }
.run-list, .study-results, .study-history { display: grid; gap: var(--gap) }
.study-history { border-radius: 10px }
@media (max-width: 920px) { .setup-view { grid-template-columns: minmax(0, 1fr) } }
@media (max-width: 520px) { .setup-form :deep(.fields) { grid-template-columns: minmax(0, 1fr) } }
</style>
