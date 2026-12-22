<script setup lang="ts">
import { computed } from 'vue'
import { count } from '../format'
import type { Exchange, Preview } from './studies'

const props = defineProps<{ level: 'transport' | 'codec', exchange?: Exchange, plan?: Preview }>()
const fromJava = computed(() => props.exchange?.direction !== 'cpp_to_java')
const local = computed(() => props.exchange?.direction === 'java_native')
const size = computed(() => {
  const reserved = props.plan?.reserved_bytes
  if (reserved == null) return '—'
  const bytes = Number(reserved)
  return bytes >= 1024 ** 2
    ? new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 1 }).format(bytes / 1024 ** 2) + ' МиБ'
    : count(reserved) + ' байт'
})
const formats: Record<string, string> = { json: 'JSON', protobuf: 'Protobuf', bytes: 'Байты' }
</script>

<template>
  <section class="panel">
    <h3>{{ level === 'codec' ? 'Схема измерений' : 'Схема обмена' }}</h3>
    <template v-if="level === 'codec'">
      <div class="codec-lanes">
        <div><strong>Java</strong><span>Кодирование ↔ декодирование</span></div>
        <div><strong>C++</strong><span>Кодирование ↔ декодирование</span></div>
      </div>
      <p>Каждый измеритель обрабатывает один и тот же набор данных в своём процессе.</p>
    </template>
    <template v-else-if="exchange">
      <figure class="exchange">
        <div class="node">{{ fromJava ? 'Java' : 'C++' }}</div>
        <div class="arrows">
          <span>{{ exchange.message }}<i aria-hidden="true"></i></span>
          <span>{{ local ? 'Результат' : 'Подтверждение' }}<i aria-hidden="true"></i></span>
        </div>
        <div class="node">{{ local ? 'Библиотека C++' : fromJava ? 'C++' : 'Java' }}</div>
        <figcaption>
          {{ fromJava ? 'Java → C++' : 'C++ → Java' }}
          <template v-if="exchange.formats.length"> · {{ exchange.formats.map(format => formats[format] ?? format).join(' / ') }}</template>
        </figcaption>
      </figure>
    </template>
    <div class="estimate">
      <h3>Оценка плана</h3>
      <dl>
        <div><dt>Время фаз, минимум</dt><dd>{{ plan ? count(plan.seconds) + ' с' : '—' }}</dd></div>
        <div><dt>Резерв диска</dt><dd>{{ size }}</dd></div>
        <div><dt>Прогоны</dt><dd>{{ count(plan?.runs) }}</dd></div>
      </dl>
      <p v-if="!plan">Проверьте план, чтобы получить расчёт.</p>
    </div>
  </section>
</template>

<style scoped>
.exchange { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: .75rem; align-items: center; margin-inline: 0 }
.node { padding: .65rem .8rem; border-radius: 8px; border: 1px solid var(--border); background: #f4f6fb; font-weight: 700; text-align: center }
.arrows { display: grid; gap: .5rem; text-align: center; min-width: 0; font-size: .82rem }
.arrows i { display: block; margin-block: .2rem; height: 9px; background: var(--study-accent); clip-path: polygon(0 37%, 94% 37%, 94% 0, 100% 50%, 94% 100%, 94% 63%, 0 63%) }
.arrows span + span i { background: var(--study-teal); transform: rotate(180deg) }
figcaption { grid-column: 1 / -1; text-align: center; color: var(--muted); font-size: .88rem }
.codec-lanes { display: grid; gap: .5rem }
.codec-lanes div { display: flex; justify-content: space-between; flex-wrap: wrap; gap: .4rem; padding: .75rem; border: 1px solid var(--border); border-radius: 8px }
.estimate { border-top: 1px solid var(--border); padding-top: 1rem }
dl div { display: flex; justify-content: space-between; gap: 1rem; padding: .65rem 0; border-bottom: 1px solid var(--border) }
dd { font-weight: 650; text-align: right }
.estimate p { margin-top: .75rem }
</style>
