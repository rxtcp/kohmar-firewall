<script setup lang="ts">
import { ref } from 'vue'
import { api } from '../api'
import { explain, root, type Request } from './studies'

type Archived = {
  id: string,
  provenance: { study_id: string, plan_sha256: string }, input_mode: string,
  analysis: { runs: number, attempts: number, accepted_runs: number, selected: { run_id: string, attempt_id: string }[] }
}

const emit = defineEmits<{ prepare: [request: Request] }>()
const file = ref<File>()
const result = ref<Archived>()
const error = ref('')
const busy = ref(false)

function choose(event: Event) {
  file.value = (event.target as HTMLInputElement).files?.[0]
  error.value = ''
}

async function upload() {
  if (!file.value || busy.value) return
  busy.value = true
  error.value = ''
  try {
    result.value = await api<Archived>(root + '/archives', {
      method: 'POST', headers: { 'Content-Type': 'application/zip' }, body: file.value,
    })
  } catch (reason) { error.value = explain(reason) }
  finally { busy.value = false }
}

async function prepare() {
  if (!result.value || busy.value) return
  busy.value = true
  error.value = ''
  try { emit('prepare', await api<Request>(root + '/archives/' + result.value.id + '/request')) }
  catch (reason) { error.value = explain(reason) }
  finally { busy.value = false }
}

function artifact(name: string) {
  return root + '/archives/' + result.value?.id + '/files?' + new URLSearchParams({ name })
}
</script>

<template>
  <details>
    <summary>Импорт архива исследования</summary>
    <form class="actions" @submit.prevent="upload">
      <label>Архив ZIP <input type="file" accept="application/zip,.zip" :disabled="busy" @change="choose"></label>
      <button type="submit" :disabled="!file || busy">Импортировать архив</button>
    </form>
    <p v-if="busy" role="status">Проверка архива…</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <section v-if="result" class="series" aria-label="Импортированное исследование">
      <p>Исходное исследование {{ result.provenance.study_id }} · принято прогонов {{ result.analysis.accepted_runs }} из {{ result.analysis.runs }}.</p>
      <div class="actions">
        <a :href="artifact('report.pdf')" download>Отчёт PDF</a>
        <a :href="artifact('analysis/summary.csv')" download>Сводка CSV</a>
        <a :href="artifact('manifest.json')" download>Источники и идентификаторы</a>
        <button type="button" :disabled="busy || result.input_mode === 'analysis_only'" @click="prepare">Проверить план воспроизведения</button>
      </div>
      <p v-if="result.input_mode === 'analysis_only'">Доступен просмотр архива. Восстанавливаемые входы отсутствуют.</p>
      <details v-if="result.analysis.selected.length">
        <summary>Принятые прогоны</summary>
        <ul><li v-for="attempt in result.analysis.selected" :key="attempt.attempt_id">
          <a :href="artifact(`runs/${attempt.run_id}/${attempt.attempt_id}/report.json`)" download>{{ attempt.attempt_id }}</a>
        </li></ul>
      </details>
    </section>
  </details>
</template>
