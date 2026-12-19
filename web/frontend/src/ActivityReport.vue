<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, saveBlob, errorMessage } from './api'
import { count, localTime } from './format'
import { modeNames, commandDetail, names, states, type Command, type TrafficPoint } from './device'

const props = defineProps<{device:string;period:number;points:TrafficPoint[];administrator?:boolean;refresh:number}>()
defineEmits<{refresh:[]}>()
type Entry = {time:string;status:string;command:Command}
const entries = ref<Entry[]>([])
const query = ref('')
const error = ref('')
const visible = computed(()=>entries.value.filter(({command:c})=>[c.operator,c.type,names[c.type],c.command_id,c.parameters?.reason]
  .some(field=>field?.toLowerCase().includes(query.value.toLowerCase()))))
watch(()=>[props.period,props.device,props.refresh], async (_,__,clean) => {
  if (!props.administrator) return
  let current = true
  clean(()=>{current=false})
  entries.value=[]
  error.value=''
  try {
    const data = await api<{entries:Entry[]}>(`/api/devices/${encodeURIComponent(props.device)}/audit?minutes=${props.period}`)
    if (current) entries.value = data.entries
  } catch (reason) { if (current) error.value=errorMessage(reason) }
},{immediate:true})
const samples = computed(()=>props.points.reduce((n,p)=>n+(p.samples??1),0))
const alerts = computed(()=>props.points.reduce((n,p)=>n+(p.alerts??0),0))
const peak = computed(()=>props.points.reduce<number|undefined>((n,p)=>p.blocked_pps==null ? n : Math.max(n??0,p.blocked_pps),undefined))
function exportCsv() {
  const keys = ['samples','in_bps','out_bps','allowed_pps','blocked_pps','cpu_percent','memory_percent','alerts'] as const
  const lines = ['time_utc,'+keys.join(','),...props.points.map(p=>[new Date(p.time).toISOString(),
    ...keys.map(k=>Number.isFinite(p[k]) ? p[k] : '')].join(','))]
  saveBlob(new Blob([lines.join('\r\n')],{type:'text/csv;charset=utf-8'}),props.device+'-'+props.period+'min.csv')
}
function exportJournal() {
  saveBlob(new Blob([JSON.stringify(visible.value,null,2)],{type:'application/json'}),props.device+'-audit.json')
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
      <div class="fields">
        <b>Снимков · {{ count(samples) }}</b><b>Получено тревог · {{ count(alerts) }}</b>
        <b>Максимум сбросов · {{ peak?.toLocaleString('ru-RU') ?? '—' }} пак/с</b>
      </div>
      <p>Скорости и нагрузка усреднены за интервалы по {{ Math.max(1,period/6) }} с. Тревоги суммируются. Пропуски означают отсутствие данных.</p>
    </template>
    <details v-if="administrator">
      <summary>Аудит действий · {{ entries.length }}</summary>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <p>До 2 000 последних изменений за выбранный период. Автовозврат отмечен отдельно.</p>
      <div class="fields"><label>Оператор, действие или причина<input v-model.trim="query" type="search"></label>
        <button :disabled="!visible.length" @click="exportJournal">Скачать аудит в JSON</button></div>
      <div class="scroll"><table><thead><tr><th>Время</th><th>Оператор</th><th>Команда</th><th>Состояние</th></tr></thead>
        <tbody><tr v-for="{command:c,time,status} of visible" :key="time+c.command_id+status">
          <td>{{ localTime(time) }}</td><td>{{ status==='restored' ? 'Устройство' : c.operator }}</td>
          <td>{{ names[c.type] || c.type }} <span v-if="c.parameters?.mode">· запрос «{{ modeNames[c.parameters.mode] }}»</span>
            <small>{{ c.parameters?.reason }}</small><code>{{ c.command_id }}</code></td>
          <td>{{ status==='restored' ? 'Автовозврат' : states[status] }} <small>{{ commandDetail(c) }}</small></td>
        </tr></tbody></table></div>
    </details>
  </div>
</template>
<style scoped>
.report {border-block:1px solid var(--border); padding-block:16px}
.fields {font-variant-numeric:tabular-nums;gap:12px}
.scroll {max-height:420px}
@media print {.scroll {max-height:none}}
</style>
