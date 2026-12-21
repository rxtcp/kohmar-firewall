<script setup lang="ts">
import { nextTick, onMounted, ref } from 'vue'
import { api, json } from '../api'
import { create, explain, pageSize, path, root, start, type Capabilities, type Origin, type Preview, type Request, type Run, type Study } from './studies'
import { useStudy } from './useStudy'
import CodecForm from './CodecForm.vue'
import StudyArchivePanel from './StudyArchivePanel.vue'
import StudyComparison from './StudyComparison.vue'
import StudyForm from './StudyForm.vue'
import StudyHistory from './StudyHistory.vue'
import StudyPreview from './StudyPreview.vue'
import StudyResult from './StudyResult.vue'
import StudyStatus from './StudyStatus.vue'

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
const { selected, card, rows, runs, runPage, runOffset, offset, loading, connected, error, select, historyPage, refresh } = useStudy()
const busy = ref(false)
const warning = ref('')
const title = ref<HTMLElement>()
const comparison = ref<Study[]>([])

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
    await select(study)
    await runPage(Math.floor(run.ordinal / pageSize) * pageSize)
    await nextTick()
    if (selected.value === study) document.getElementById('attempt-' + attempt)?.focus()
  } catch (reason) { warning.value = explain(reason) }
  finally { busy.value = false }
}

async function load() {
  warning.value = ''
  try {
    stand.value = await api<Capabilities>(root + '/capabilities')
    if (stand.value.reason === 'stand_forbidden') return
    const query = new URLSearchParams(location.search).get('study')
    if (query && query !== 'new') void select(query)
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
  if (!command || busy.value) return
  busy.value = true
  warning.value = ''
  try {
    const draft = await create(command.request, command.createKey, command.plan, origin.value)
    const result = await start(draft, command.plan, command.startKey)
    checked.value = undefined
    await select(result.id)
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
  warning.value = ''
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
  <div class="experiment-layout">
    <section class="panel">
      <div class="panel-title">
        <h2 tabindex="-1" ref="title">Связь Java и C++</h2>
        <button v-if="selected || origin" :disabled="busy" @click="reset">Новое исследование</button>
      </div>
      <p v-if="warning" class="error" role="alert">{{ warning }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button v-if="error || (!stand && warning)" @click="load">Повторить запрос</button>
      <template v-if="stand">
        <p v-if="stand.reason === 'stand_forbidden'" role="status">Нет разрешённых стендов. Обратитесь к администратору.</p>
        <template v-else>
          <div class="actions">
            <span class="tag" :class="stand.available ? 'complete' : 'failed'">
              {{ stand.available ? 'Агенты готовы' : 'Агенты недоступны' }}
            </span>
            <span v-if="!stand.operator" class="muted">Только просмотр</span>
            <button v-if="!stand.available" @click="load">Проверить стенд</button>
          </div>
          <StudyArchivePanel v-if="stand.operator" @prepare="prepareArchive" />
          <StudyComparison v-if="comparison.length" :studies="comparison" @remove="toggleComparison"
            @open-study="select" @open-attempt="openComparisonAttempt" />
          <template v-if="selected">
            <StudyStatus v-if="card" :key="card.id" :card="card" :connected="connected" :busy="busy" :operator="stand.operator"
              @control="control" @copy="copy" />
            <a v-if="card?.total" :href="path(card.id) + '/archive'" download>Скачать архив исследования</a>
            <p v-else-if="!error" role="status">Загрузка исследования…</p>
            <StudyResult v-if="card && runs.length" :key="selected" :id="selected" :runs="runs"
              :offset="runOffset" :total="card.total" @page="runPage" />
          </template>
          <template v-else-if="stand.example">
            <p v-if="origin?.relation === 'derive'">Измените параметры исследования {{ origin.study.id }} и проверьте отличия.</p>
            <div class="actions" v-if="stand.codecs && !origin" role="group" aria-label="Уровень исследования">
              <button :disabled="busy" :aria-pressed="level === 'transport'" @click="changeLevel('transport')">Передача</button>
              <button :disabled="busy" :aria-pressed="level === 'codec'" @click="changeLevel('codec')">Сериализация</button>
            </div>
            <template v-if="origin?.relation !== 'reproduce'">
              <CodecForm v-if="level === 'codec' && stand.codecs" :key="origin?.study.id ?? imported?.order_seed" :catalog="stand.codecs"
                :example="imported?.level === 'codec' ? imported : origin?.study.request.level === 'codec' ? origin.study.request : stand.codecs.example"
                :operator="stand.operator" @checked="preview" @change="checked = undefined" />
              <StudyForm v-else :key="'transport-' + (origin?.study.id ?? imported?.order_seed)"
                :example="imported?.level === 'transport' ? imported : origin?.study.request.level === 'transport' ? origin.study.request : stand.example"
                :capabilities="stand" @checked="preview" @change="checked = undefined" />
            </template>
            <StudyPreview v-if="checked" :key="checked.createKey" :plan="checked.plan" :origin="origin" :busy="busy" @launch="launch" />
          </template>
        </template>
      </template>
      <p v-else-if="!warning" role="status">Проверка стенда…</p>
    </section>
    <StudyHistory v-if="stand && stand.reason !== 'stand_forbidden'" :rows="rows" :offset="offset" :selected="selected"
      :busy="busy" :loading="loading" :comparison="comparison.map(study => study.id)"
      @select="select" @page="historyPage" @compare="toggleComparison" />
  </div>
</template>
