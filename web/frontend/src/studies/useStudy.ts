import { nextTick, onMounted, onUnmounted, ref } from 'vue'
import { api, studyStream } from '../api'
import { active, collection, explain, pageSize, path, urlSelection, type Run, type Study } from './studies'

export function useStudy() {
  const selected = ref('')
  const card = ref<Study>()
  const rows = ref<Study[]>([])
  const runs = ref<Run[]>([])
  const runOffset = ref(0)
  const runVariant = ref('')
  let pageRequest = 0
  const error = ref('')
  const offset = ref(0)
  const loading = ref(false)
  const connected = ref(false)
  let stream: EventSource | undefined
  let fallback: number
  let request = 0
  let listing = 0
  let disposed = false

  async function historyPage(start = offset.value) {
    if (disposed) return
    const current = ++listing
    loading.value = true
    try {
      const items = await api<Study[]>(collection + '?limit=10&offset=' + start)
      if (current !== listing) return
      rows.value = items
      offset.value = start
    } catch (reason) {
      if (current === listing) error.value = explain(reason)
    } finally { if (current === listing) loading.value = false }
  }
  function disconnect() {
    window.clearTimeout(fallback)
    stream?.close()
    stream = undefined
    connected.value = false
  }
  function schedule() {
    window.clearTimeout(fallback)
    if (!document.hidden && selected.value && !disposed)
      fallback = window.setTimeout(() => refresh(selected.value), connected.value ? 10000 : 2500)
  }
  function listen(study: Study) {
    if (!active(study.status)) { disconnect(); return }
    schedule()
    if (stream || !navigator.onLine || document.hidden || !window.EventSource) return
    const source = studyStream(study.id)
    stream = source
    source.onmessage = event => {
      if (stream !== source) return
      const reconnected = !connected.value
      connected.value = true
      if (reconnected || Number(event.data) > (card.value?.revision ?? -1)) void refresh(study.id)
    }
    source.onerror = () => {
      if (stream !== source) return
      disconnect()
      schedule()
    }
  }

  async function runPage(start = runOffset.value, variant = runVariant.value) {
    const id = selected.value
    if (disposed || !id) return
    const sequence = ++pageRequest
    if (variant !== runVariant.value) {
      runs.value = []
      runOffset.value = start
      runVariant.value = variant
    }
    try {
      const query = new URLSearchParams({ limit: String(pageSize), offset: String(start) })
      if (variant) query.set('variant', variant)
      const entries = await api<Run[]>(path(id) + '/runs?' + query)
      if (sequence !== pageRequest) return
      runs.value = entries
      runOffset.value = start
    } catch (reason) {
      if (sequence === pageRequest) error.value = explain(reason)
    }
  }
  async function refresh(id: string, focus = false) {
    if (disposed) return
    const current = ++request
    try {
      const study = await api<Study>(path(id))
      if (current !== request || selected.value !== id || study.id !== id) return
      const previous = card.value
      if (previous && study.revision < previous.revision) { schedule(); return }
      card.value = study
      error.value = ''
      const index = rows.value.findIndex(row => row.id === id)
      if (index >= 0) rows.value[index] = study
      listen(study)
      if (focus) {
        await nextTick()
        if (current === request) document.getElementById('study-card')?.focus()
      }
      if (!active(study.status) || (study.accepted && previous?.accepted !== study.accepted)) {
        await runPage()
      }
    } catch (reason) {
      if (current !== request) return
      error.value = explain(reason)
      if (card.value && active(card.value.status)) schedule()
    }
  }
  async function select(id: string) {
    if (disposed) return
    disconnect()
    ++request
    selected.value = id
    card.value = undefined
    ++pageRequest
    runOffset.value = 0
    runVariant.value = ''
    runs.value = []
    error.value = ''
    urlSelection(id || 'new')
    if (id) await refresh(id, true)
  }
  function offline() {
    disconnect()
    if (card.value && active(card.value.status)) schedule()
  }
  function visibility() {
    if (document.hidden) disconnect()
    else if (selected.value) void refresh(selected.value)
  }
  onMounted(() => {
    window.addEventListener('offline', offline)
    window.addEventListener('online', visibility)
    document.addEventListener('visibilitychange', visibility)
  })
  onUnmounted(() => {
    disposed = true
    ++request
    ++listing
    ++pageRequest
    disconnect()
    window.removeEventListener('offline', offline)
    window.removeEventListener('online', visibility)
    document.removeEventListener('visibilitychange', visibility)
  })
  return { selected, card, rows, runs, runPage, runOffset, runVariant, offset, loading, connected, error, select, historyPage, refresh }
}
