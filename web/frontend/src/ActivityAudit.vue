<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, saveBlob, errorMessage } from './api'
import { localTime } from './format'
import { modeNames, commandDetail, names, states, type Command } from './device'

const props = defineProps<{ device: string; period: number; refresh: number }>()
type Entry = {time:string;status:string;command:Command}
const entries = ref<Entry[]>([])
const query = ref('')
const error = ref('')
const visible = computed(()=>entries.value.filter(({command:c})=>[c.operator,c.type,names[c.type],c.command_id,c.parameters?.reason]
  .some(field=>field?.toLowerCase().includes(query.value.toLowerCase()))))
watch(()=>[props.period,props.device,props.refresh], async (_,__,clean) => {
  let current = true
  clean(()=>{current=false})
  entries.value=[]
  error.value=''
  try {
    const data = await api<{entries:Entry[]}>(`/api/devices/${encodeURIComponent(props.device)}/audit?minutes=${props.period}`)
    if (current) entries.value = data.entries
  } catch (reason) { if (current) error.value=errorMessage(reason) }
},{immediate:true})
function exportJournal() {
  saveBlob(new Blob([JSON.stringify(visible.value,null,2)],{type:'application/json'}),props.device+'-audit.json')
}
</script>

<template>
  <details class="panel audit-report">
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
</template>

<style scoped>
.audit-report .scroll { max-height: 420px }
@media print { .audit-report { display: none } }
</style>
