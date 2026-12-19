<script setup lang="ts">
import { nextTick, onMounted, ref } from 'vue'
import { api } from '../api'
import { create, explain, path, root, start, type Capabilities, type Preview, type Request, type Study } from './studies'
import { useStudy } from './useStudy'
import StudyForm from './StudyForm.vue'
import StudyHistory from './StudyHistory.vue'
import StudyPreview from './StudyPreview.vue'
import StudyResult from './StudyResult.vue'
import StudyStatus from './StudyStatus.vue'

const stand = ref<Capabilities>()
const checked = ref<{ request: Request, plan: Preview, createKey: string, startKey: string }>()
const { selected, card, rows, runs, offset, loading, connected, error, select, historyPage, refresh } = useStudy()
const busy = ref(false)
const warning = ref('')
const title = ref<HTMLElement>()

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
    const draft = await create(command.request, command.createKey)
    const result = await start(draft, command.plan, command.startKey)
    checked.value = undefined
    await select(result.id)
    await historyPage(0)
  } catch (reason) { warning.value = explain(reason) }
  finally { busy.value = false }
}

async function cancel() {
  if (!selected.value || busy.value) return
  busy.value = true
  const id = selected.value
  try {
    await api<Study>(path(id) + '/cancel', { method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() } })
    if (selected.value === id) await refresh(id, true)
  } catch (reason) { warning.value = explain(reason) }
  finally { busy.value = false }
}
async function reset() {
  checked.value = undefined
  warning.value = ''
  await select('')
  await nextTick()
  title.value?.focus()
}
</script>

<template>
  <div class="experiment-layout">
    <section class="panel">
      <div class="panel-title">
        <h2 tabindex="-1" ref="title">Связь Java и C++</h2>
        <button v-if="selected" :disabled="busy" @click="reset">Новое исследование</button>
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
          <template v-if="selected">
            <StudyStatus v-if="card" :key="card.id" :card="card" :connected="connected" :busy="busy" :operator="stand.operator" @cancel="cancel" />
            <p v-else-if="!error" role="status">Загрузка исследования…</p>
            <StudyResult v-if="runs.length" :key="selected" :id="selected" :runs="runs" />
          </template>
          <template v-else-if="stand.example">
            <StudyForm :example="stand.example" :capabilities="stand" @checked="preview" @change="checked = undefined" />
            <StudyPreview v-if="checked" :key="checked.createKey" :plan="checked.plan" :busy="busy" @launch="launch" />
          </template>
        </template>
      </template>
      <p v-else-if="!warning" role="status">Проверка стенда…</p>
    </section>
    <StudyHistory v-if="stand && stand.reason !== 'stand_forbidden'" :rows="rows" :offset="offset" :selected="selected"
      :busy="busy" :loading="loading" @select="select" @page="historyPage" />
  </div>
</template>
