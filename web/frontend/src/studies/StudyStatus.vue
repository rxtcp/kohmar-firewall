<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { count, localTime } from '../format'
import { active, label, type Origin, type Study } from './studies'
const props = defineProps<{ card: Study, connected: boolean, busy: boolean, operator: boolean }>()
defineEmits<{ control: [action: 'cancel' | 'pause' | 'resume'], copy: [relation: Origin['relation']] }>()
const resumable = computed(() => ['paused', 'interrupted'].includes(props.card.status))
const now = ref(Date.now())
const elapsed = computed(() => Math.max(0, Math.floor((now.value - Date.parse(props.card.started_at ?? props.card.created_at)) / 1000)))
const dialog = ref<HTMLDialogElement>()
let timer: number
onMounted(() => { timer = window.setInterval(() => { now.value = Date.now() }, 1000) })
onUnmounted(() => window.clearInterval(timer))
</script>

<template>
  <div class="series">
    <div class="panel-title">
      <h2 tabindex="-1" id="study-card">Исследование</h2>
      <span class="tag" role="status" :class="card.status">{{ label(card.status) }}</span>
    </div>
    <p><code>{{ card.id }}</code></p>
    <p v-if="card.parent_id">{{ card.relation === 'derive' ? 'Создано на основе' : 'Воспроизведение' }} {{ card.parent_id }}</p>
    <p v-if="card.request.level === 'codec'">{{ card.request.variants.map(item => item.adapter).join(', ') }} ·
      {{ card.request.workload.corpus }} · {{ card.request.workload.payload_bytes.join(', ') }} байт · Seed {{ card.request.workload.seed }}</p>
    <p v-else>{{ card.request.workload.direction === 'java_to_cpp' ? 'Java → C++' : 'C++ → Java' }} ·
      {{ card.request.placement === 'in_process' ? 'одна JVM агента' : card.request.placement === 'two_hosts' ? 'два узла' : 'один хост' }} ·
      {{ card.request.variants.map(item => item.adapter + '/' + item.profile).join(', ') }} ·
      {{ card.request.workload.rate_per_second.join(', ') }} событий/с ·
      {{ card.request.workload.payload_bytes.join(', ') }} байт · Seed {{ card.request.workload.seed }}</p>
    <dl class="facts" v-if="active(card.status)">
      <div><dt>Фаза</dt><dd>{{ card.request.level === 'codec' && card.phase === 'draining' ? 'Завершение записи' : label(card.phase ?? card.status) }}</dd></div>
      <div><dt>Прогон</dt><dd>{{ card.ordinal == null ? '—' : card.ordinal + 1 }} из {{ card.total }}</dd></div>
      <div><dt>{{ card.started_at ? 'Прошло с начала прогона' : 'С момента создания' }}</dt><dd>{{ elapsed }} с</dd></div>
      <div v-if="card.request.level === 'transport'"><dt>Подтверждено в прогоне</dt><dd>{{ count(card.acknowledged) }}</dd></div>
      <div v-if="card.request.level === 'transport'"><dt>Пропущено при переполнении</dt><dd>{{ count(card.dropped) }}</dd></div>
      <div><dt>Обновления</dt><dd>{{ connected ? 'События SSE' : 'Резервный опрос' }}</dd></div>
    </dl>
    <p>Принято прогонов {{ card.accepted }} из {{ card.total }} · Обновлено {{ localTime(card.updated_at) }}</p>
    <p v-if="card.reason" :class="{ error: card.status === 'failed' }">Причина · {{ card.reason }}</p>
    <div v-if="operator" class="actions">
      <button v-if="['queued', 'running'].includes(card.status)" :disabled="busy"
              @click="$emit('control', 'pause')">Приостановить</button>
      <button v-if="resumable" :disabled="busy" @click="$emit('control', 'resume')">Продолжить</button>
      <button v-if="active(card.status) || resumable" class="danger" :disabled="busy || card.status === 'cancelling'"
            @click="dialog?.showModal()">Остановить исследование</button>
      <template v-if="['complete', 'failed', 'cancelled'].includes(card.status)">
        <button :disabled="busy" @click="$emit('copy', 'reproduce')">Воспроизвести</button>
        <button :disabled="busy" @click="$emit('copy', 'derive')">Создать на основе</button>
      </template>
    </div>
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
