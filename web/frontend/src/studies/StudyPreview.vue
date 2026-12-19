<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { count } from '../format'
import type { Preview } from './studies'

defineProps<{ plan: Preview, busy: boolean }>()
defineEmits<{ launch: [] }>()
const title = ref<HTMLElement>()
onMounted(() => title.value?.focus())
</script>

<template>
  <section class="scenario" aria-label="Предварительный план">
    <h3 ref="title" tabindex="-1">План проверен</h3>
    <p>{{ plan.available ? 'Агенты готовы' : 'Агенты недоступны' }} · {{ plan.plan.parameters.variants[0].profile }}</p>
    <dl class="facts">
      <div><dt>Прогоны</dt><dd>{{ plan.runs }}</dd></div>
      <div><dt>Событий в прогоне</dt><dd>{{ count(plan.plan.parameters.timing.measure_s * plan.plan.parameters.workload.rate_per_second[0]) }}</dd></div>
      <div><dt>Фазы без учёта запуска</dt><dd>{{ plan.seconds }} с</dd></div>
      <div><dt>Резерв диска</dt><dd>{{ count(plan.reserved_bytes) }} байт</dd></div>
    </dl>
    <details><summary>Нормализованный план и SHA-256</summary>
      <code>{{ plan.plan_sha256 }}</code>
      <pre>{{ JSON.stringify(plan.plan, null, 2) }}</pre>
    </details>
    <p>План фиксируется при запуске. Закрытие вкладки оставит серию на сервере. Данные хранятся 30 дней.</p>
    <button class="primary" :disabled="busy || !plan.available" @click="$emit('launch')">
      {{ busy ? 'Запуск…' : 'Запустить исследование' }}
    </button>
  </section>
</template>

<style scoped>
pre { white-space: pre-wrap; font-size: .86rem; max-height: 20rem; overflow: auto }
</style>
