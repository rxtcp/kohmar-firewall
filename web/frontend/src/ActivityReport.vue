<script setup lang="ts">
import { computed } from 'vue'
import { saveBlob } from './api'
import { count, localTime } from './format'
import type { TrafficPoint } from './device'

const props = defineProps<{device:string;period:number;points:TrafficPoint[]}>()
defineEmits<{refresh:[]}>()
const samples = computed(()=>props.points.reduce((n,p)=>n+(p.samples??1),0))
const alerts = computed(()=>props.points.reduce((n,p)=>n+(p.alerts??0),0))
const peak = computed(()=>props.points.reduce<number|undefined>((n,p)=>p.blocked_pps==null ? n : Math.max(n??0,p.blocked_pps),undefined))
function exportCsv() {
  const keys = ['samples','in_bps','out_bps','allowed_pps','blocked_pps','cpu_percent','memory_percent','alerts'] as const
  const lines = ['time_utc,'+keys.join(','),...props.points.map(p=>[new Date(p.time).toISOString(),
    ...keys.map(k=>Number.isFinite(p[k]) ? p[k] : '')].join(','))]
  saveBlob(new Blob([lines.join('\r\n')],{type:'text/csv;charset=utf-8'}),props.device+'-'+props.period+'min.csv')
}
function printReport() { window.print() }
</script>
<template>
  <div class="report">
    <div class="actions">
      <b>{{ device }}</b>
      <button @click="$emit('refresh')">Обновить отчёт</button>
      <button :disabled="!points.length" @click="exportCsv">Скачать CSV</button>
      <button :disabled="!points.length" @click="printReport">Печать / PDF</button>
    </div>
    <template v-if="points.length">
      <p>{{ localTime(new Date(points[0].time).toISOString()) }} — {{ localTime(new Date(points.at(-1)!.time).toISOString()) }}</p>
      <div class="facts report-facts">
        <div><b>Снимков · {{ count(samples) }}</b></div><div><b>Получено тревог · {{ count(alerts) }}</b></div>
        <div><b>Пик блокировок · {{ peak?.toLocaleString('ru-RU') ?? '—' }} пак/с</b></div>
      </div>
      <p>Скорости и нагрузка усреднены за интервалы по {{ Math.max(1,period/6) }} с. Тревоги суммируются. Пропуски означают отсутствие данных.</p>
    </template>
  </div>
</template>
<style scoped>
.report {border-block:1px solid var(--border); padding-block:16px}
.report-facts {font-variant-numeric:tabular-nums; gap:12px; margin-block: .65rem}
@media print {.report .actions button {display:none}}
</style>
