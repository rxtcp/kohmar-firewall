<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { count, localTime } from '../format'
import { active, label, type Study } from './studies'
const props = defineProps<{ card: Study, connected: boolean, busy: boolean, operator: boolean }>()
defineEmits<{ cancel: [] }>()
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
    <p>{{ card.request.variants[0].profile }} · {{ card.request.workload.rate_per_second[0] }} событий/с ·
      {{ card.request.workload.payload_bytes[0] }} байт · Seed {{ card.request.workload.seed }}</p>
    <dl class="facts" v-if="active(card.status)">
      <div><dt>Фаза</dt><dd>{{ label(card.phase ?? card.status) }}</dd></div>
      <div><dt>Прогон</dt><dd>{{ card.ordinal == null ? '—' : card.ordinal + 1 }} из {{ card.request.repetitions }}</dd></div>
      <div><dt>{{ card.started_at ? 'Прошло с начала прогона' : 'С момента создания' }}</dt><dd>{{ elapsed }} с</dd></div>
      <div><dt>Подтверждено в прогоне</dt><dd>{{ count(card.acknowledged) }}</dd></div>
      <div><dt>Пропущено при переполнении</dt><dd>{{ count(card.dropped) }}</dd></div>
      <div><dt>Обновления</dt><dd>{{ connected ? 'События SSE' : 'Резервный опрос' }}</dd></div>
    </dl>
    <p>Принято прогонов {{ card.accepted }} из {{ card.request.repetitions }} · Обновлено {{ localTime(card.updated_at) }}</p>
    <p v-if="card.reason" :class="{ error: card.status === 'failed' }">Причина · {{ card.reason }}</p>
    <button v-if="operator && active(card.status)" class="danger" :disabled="busy || card.status === 'cancelling'"
            @click="dialog?.showModal()">Остановить исследование</button>
    <dialog ref="dialog" aria-labelledby="stop-title">
      <h2 id="stop-title">Остановить исследование?</h2>
      <p>Текущая попытка прервётся. Принятые результаты сохранятся.</p>
      <div class="actions">
        <button autofocus @click="dialog?.close()">Продолжить выполнение</button>
        <button class="danger" @click="dialog?.close(); $emit('cancel')">Подтвердить остановку</button>
      </div>
    </dialog>
  </div>
</template>
