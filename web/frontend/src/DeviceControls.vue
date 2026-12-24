<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, errorMessage, HttpError, json } from './api'

import FirewallPanel from './FirewallPanel.vue'
import { names, states, commandDetail, firewallMode, modeNames, type Command, type Snapshot } from './device'
import { localTime } from './format'
import Icon from './Icon.vue'
import PolicyPanel from './PolicyPanel.vue'
import TrainingPanel from './TrainingPanel.vue'
import SomMap from './SomMap.vue'

const props = defineProps<{
  user: string; id: string; online: boolean; operator: boolean; supported: boolean; boot?: string
  capabilities?: string[]; snapshot?: Snapshot; commands?: Record<string, Command>; lastContact?: string; contactAge?: string; screen: string
  somCell?: { index: number; version: string }
}>()
const error = ref('')
const errorPanel = ref<HTMLElement>()
watch(errorPanel, panel => {
  // The disabled submit button loses focus. Preserve any subsequent user navigation.
  if (panel && document.activeElement === document.body) panel.focus()
}, { flush: 'post' })
const submitted = ref('')
const submitting = ref(false)
const canSend = computed(() => props.online && props.operator && props.supported && props.snapshot?.command_journal_available)
const order = computed(() => Object.values(props.commands ?? {}).slice().reverse())
async function send(type: string, parameters: Record<string, unknown> = {}) {
  if (!(type === 'firewall_mode' ? modeReady.value : ready.value)) return ''
  error.value = ''
  submitted.value = ''
  submitting.value = true
  const target = props.id
  const path = `/api/devices/${encodeURIComponent(target)}`
  const key = JSON.stringify(['kohmar.command', props.user, target, type, parameters])
  try {
    const saved = sessionStorage.getItem(key)
    const command_id = saved ?? crypto.randomUUID()
    const body = json({ command_id, type, parameters })
    if (saved) {
      const current = await api<{ commands?: Record<string, Command> }>(path)
      if (current.commands?.[command_id]) {
        sessionStorage.removeItem(key)
        if (target === props.id) submitted.value = command_id
        return command_id
      }
    }
    sessionStorage.setItem(key, command_id)
    await api(`${path}/commands`, body)
    sessionStorage.removeItem(key)
    if (target === props.id) submitted.value = command_id
    return command_id
  } catch (reason) {
    if (reason instanceof HttpError && [400, 409, 422].includes(reason.status)) sessionStorage.removeItem(key)
    if (target === props.id) error.value = errorMessage(reason)
    return ''
  } finally {
    submitting.value = false
  }
}

const emit = defineEmits<{ journal: []; navigate: [screen: string, anchor?: string] }>()
const mostRecent = computed(() => order.value[0])
const modes = computed(() => props.capabilities?.includes('firewall_mode') === true)
const sendingMode = ref('')
const modeCommand = computed(() => order.value.find(row => row.type === 'firewall_mode'))
const switching = computed(() => ['applying', 'checking', 'restoring'].includes(props.snapshot?.mode_guard?.phase ?? '') || !!sendingMode.value ||
  order.value.some(row => row.type === 'firewall_mode' && ['queued', 'delivered'].includes(row.status)))
const ready = computed(() => !!canSend.value && !submitting.value && !switching.value && props.snapshot?.daemon_running !== false)
const modeReady = computed(() => !!canSend.value && !!props.boot && modes.value && !submitting.value &&
  !switching.value && !order.value.some(row => ['queued', 'delivered'].includes(row.status)))
watch(() => props.commands, commands => {
  if (commands?.[sendingMode.value]) sendingMode.value = ''
})
async function changeMode(mode: string, options: Record<string, unknown> = {}) {
  const id = await send('firewall_mode', { mode, boot_id: props.boot, ...options })
  if (id && !props.commands?.[id]) sendingMode.value = id
}
const latest = computed(() => props.commands?.[submitted.value])
const status = ref('')
const query = ref('')
const rows = computed(() => {
  if (props.screen !== 'commands') return latest.value ? [latest.value] : []
  return order.value.filter(row => (!status.value || row.status === status.value) &&
    [row.type, names[row.type], row.command_id].some(value => value?.toLowerCase().includes(query.value.toLowerCase())))
})
const observedMode = computed(() => firewallMode(props.snapshot))
watch(() => props.screen, () => { submitted.value = error.value = '' })
defineExpose({ send, ready })
</script>

<template>
  <div v-if="error" ref="errorPanel" tabindex="-1" role="alert" class="error feedback">
    <div>Не удалось отправить команду. {{ error }}</div>
    <button class="icon" aria-label="Скрыть ошибку" @click="error = ''"><Icon name="close" /></button>
  </div>
  <div v-if="submitted" role="status" class="feedback">
    <div>Команда принята сервером. <b>{{ latest ? states[latest.status] : 'Ожидаем ответ устройства' }}</b>
      <span v-if="latest?.status === 'rejected'"> {{ commandDetail(latest) }}</span>
      <code>{{ submitted }}</code>
    </div>
    <button class="link" @click="emit('journal')">Журнал команд <Icon name="arrow" /></button>
    <button class="icon" aria-label="Скрыть сообщение" @click="submitted = ''"><Icon name="close" /></button>
  </div>
  <p v-if="!canSend && !['overview', 'commands'].includes(screen) && (online || !snapshot)" class="notice">
    {{ !operator ? 'В режиме наблюдения команды недоступны.' :
      !online ? 'Для управления требуется связь с устройством.' :
      !supported ? 'Устройство не поддерживает команды.' : 'Журнал команд устройства недоступен. Отправка приостановлена.' }}
  </p>
  <FirewallPanel v-if="snapshot && (screen === 'overview' || (screen === 'policy' && modes))"
                 :snapshot="snapshot" :online="online" :boot="boot" :operator="operator" :supported="modes"
                 :guarded="capabilities?.includes('mode_guard') === true" :managed="capabilities?.includes('lifecycle') === true" :ready="modeReady" :switching="switching"
                 :command="modeCommand" @change="changeMode" />
  <p v-else-if="snapshot?.daemon_running === false && screen !== 'commands'" class="notice">
    Служба остановлена. Запустите защиту или мониторинг в разделе «Обзор».
  </p>
  <KeepAlive>
    <PolicyPanel :advanced="capabilities?.includes('policy_networks') === true" v-if="screen === 'policy'" :modes="modes"
      :snapshot="snapshot" :boot="boot" :ready="ready" :send="send">
      <template #command>
        <section class="panel command-summary">
          <h2>Последняя команда</h2>
          <template v-if="mostRecent">
            <div class="panel-title">
              <b>{{ names[mostRecent.type] ?? mostRecent.type }}</b>
              <span class="tag" :class="mostRecent.status">{{ states[mostRecent.status] ?? mostRecent.status }}</span>
            </div>
            <code>{{ mostRecent.command_id }}</code>
            <dl class="list">
              <div><dt>Создана</dt><dd>{{ localTime(mostRecent.created_at) }}</dd></div>
              <div><dt>Ответ устройства</dt><dd>{{ mostRecent.observed_at ? localTime(mostRecent.observed_at) : 'Нет ответа' }}</dd></div>
            </dl>
            <p v-if="commandDetail(mostRecent)">{{ commandDetail(mostRecent) }}</p>
          </template>
          <p v-else>Команд пока нет.</p>
        </section>
      </template>
    </PolicyPanel>
    <TrainingPanel v-else-if="screen === 'settings' || screen === 'training'" :snapshot="snapshot" :ready="ready"
      :send="send" :recording="screen === 'training'" />
    <SomMap v-else-if="screen === 'som'" :model="snapshot?.som" :settings="snapshot?.settings" :training="snapshot?.training"
      :commands="commands" :ready="ready" :send="send" :target="somCell" @record="emit('navigate', 'training')" />
  </KeepAlive>
  <section v-if="screen === 'commands' || (screen !== 'policy' && rows.length)" class="panel">
    <h2>{{ screen === 'commands' ? 'Команды устройства' : 'Последняя команда' }}</h2>
    <template v-if="screen === 'commands'">
      <section aria-label="Последний снимок устройства">
        <dl class="facts">
          <div><dt>Режим по снимку</dt><dd>{{ observedMode ? modeNames[observedMode] : 'Не подтверждён' }}</dd></div>
          <div><dt>Связь с устройством</dt><dd>{{ online ? 'На связи' : 'Нет связи' }}</dd></div>
          <div><dt>Последний контакт</dt><dd>
            <time v-if="contactAge" :datetime="lastContact" :title="localTime(lastContact)">{{ contactAge }}</time>
            <span v-else>Нет данных</span>
          </dd></div>
        </dl>
      </section>
      <p>«Отправлено» означает, что сервер включил команду в ответ обмена. Результат появляется после ответа устройства.</p>
      <div v-if="order.length" class="fields">
        <label>Статус команды<select v-model="status"><option value="">Все</option>
          <option v-for="(label, name) in states" :key="name" :value="name">{{ label }}</option>
        </select></label>
        <label>Поиск команд<input type="search" v-model.trim="query" placeholder="Название или ID"></label>
      </div>
    </template>
    <p v-if="!rows.length">{{ order.length ? 'Команд по этим условиям нет.' : 'Команд пока нет.' }}</p>
    <div v-else class="scroll">
      <table class="responsive">
        <thead><tr><th>Команда</th><th>Создана</th><th>Результат</th>
          <th v-if="screen === 'commands'">Ответ устройства</th><th>Диагностика</th></tr></thead>
        <tbody><tr v-for="command in rows" :key="command.command_id">
          <td data-label="Команда">{{ names[command.type] }}
            <small v-if="screen === 'commands' && command.parameters?.mode">Запрошен режим «{{ modeNames[command.parameters.mode] }}»</small>
            <span v-else-if="command.parameters?.mode"> · {{ modeNames[command.parameters.mode] }}</span>
            <small>{{ command.operator }} {{ command.parameters?.reason }}</small>
            <code>{{ command.type }} · {{ command.command_id }}</code></td>
          <td data-label="Создана"><time v-if="command.created_at" :datetime="command.created_at">{{ localTime(command.created_at) }}</time>
            <span v-else>Нет данных</span></td>
          <td data-label="Результат"><span class="tag" :class="command.status">{{ states[command.status] ?? command.status }}</span></td>
          <td v-if="screen === 'commands'" data-label="Ответ устройства">
            <time v-if="command.observed_at" :datetime="command.observed_at">{{ localTime(command.observed_at) }}</time>
            <span v-else>Нет ответа</span>
          </td>
          <td data-label="Диагностика">{{ commandDetail(command) || '—' }}</td>
        </tr></tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
.command-summary dd { font-size: .92rem }
</style>
