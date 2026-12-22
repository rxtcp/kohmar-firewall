<script setup lang="ts">
import { computed, ref } from 'vue'
import { localTime } from '../format'
import { active, label, path, type Origin, type Study } from './studies'
const props = defineProps<{ card: Study, busy: boolean, operator: boolean }>()
defineEmits<{ control: [action: 'cancel' | 'pause' | 'resume'], copy: [relation: Origin['relation']] }>()
const resumable = computed(() => ['paused', 'interrupted'].includes(props.card.status))
const direction = computed(() => {
  const request = props.card.request
  if (request.placement === 'in_process') return 'Java → библиотека C++'
  return request.level === 'transport' && request.workload.direction === 'java_to_cpp' ? 'Java → C++' : 'C++ → Java'
})
const dialog = ref<HTMLDialogElement>()
</script>

<template>
  <div class="panel study-status">
    <div class="status-line">
      <div class="actions">
        <h2 tabindex="-1" id="study-card">Исследование</h2>
        <span class="tag" role="status" :class="card.status">{{ label(card.status) }}</span>
      </div>
      <div class="actions">
        <a v-if="card.total" :href="path(card.id) + '/archive'" download>Скачать архив исследования</a>
        <template v-if="operator">
          <button v-if="['queued', 'running'].includes(card.status)" :disabled="busy"
                  @click="$emit('control', 'pause')">Приостановить</button>
          <button v-if="resumable" :disabled="busy" @click="$emit('control', 'resume')">Продолжить</button>
          <button v-if="active(card.status) || resumable" class="danger" :disabled="busy || card.status === 'cancelling'"
                @click="dialog?.showModal()">Остановить исследование</button>
          <template v-if="['complete', 'failed', 'cancelled'].includes(card.status)">
            <button :disabled="busy" @click="$emit('copy', 'reproduce')">Воспроизвести</button>
            <button :disabled="busy" @click="$emit('copy', 'derive')">Создать на основе</button>
          </template>
        </template>
      </div>
    </div>
    <div class="status-line">
      <code>{{ card.id }}</code>
      <p>Принято прогонов {{ card.accepted }} из {{ card.total }} · Обновлено {{ localTime(card.updated_at) }}</p>
    </div>
    <p v-if="card.reason" :class="{ error: card.status === 'failed' }">Причина · {{ card.reason }}</p>
    <details>
      <summary>Параметры исследования</summary>
      <p v-if="card.parent_id">{{ card.relation === 'derive' ? 'Создано на основе' : 'Воспроизведение' }} {{ card.parent_id }}</p>
      <p v-if="card.request.level === 'codec'">{{ card.request.variants.map(item => item.adapter).join(', ') }} ·
        {{ card.request.workload.corpus }} · {{ card.request.workload.payload_bytes.join(', ') }} байт · Seed {{ card.request.workload.seed }}</p>
      <p v-else>{{ direction }} ·
        {{ card.request.placement === 'in_process' ? 'одна JVM агента' : card.request.placement === 'two_hosts' ? 'два узла' : 'один хост' }} ·
        {{ card.request.variants.map(item => item.adapter + '/' + item.profile).join(', ') }} ·
        {{ card.request.workload.rate_per_second.join(', ') }} событий/с ·
        {{ card.request.workload.payload_bytes.join(', ') }} байт · Seed {{ card.request.workload.seed }}</p>
    </details>
    <dialog ref="dialog" aria-labelledby="stop-title">
      <h2 id="stop-title">Остановить исследование?</h2>
      <p>Текущая попытка прервётся. Принятые результаты сохранятся.</p>
      <div class="actions">
        <button autofocus @click="dialog?.close()">Продолжить выполнение</button>
        <button class="danger" @click="dialog?.close(); $emit('control', 'cancel')">Подтвердить остановку</button>
      </div>
    </dialog>
  </div>
</template>

<style scoped>
.study-status > * + * { margin-top: .6rem }
.status-line { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .35rem 1rem }
.status-line code { color: var(--muted) }
.status-line a { display: inline-block; color: var(--study-accent); padding: .45rem .65rem; border: 1px solid var(--border); border-radius: 8px; font-size: .9rem; text-decoration: none }
.status-line a:hover { text-decoration: underline }
.status-line .danger:not(:disabled) { border-color: #d7a394 }
</style>
