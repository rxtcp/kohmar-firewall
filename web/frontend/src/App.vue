<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import ScoreTimeline from './ScoreTimeline.vue'
import Experiments from './Experiments.vue'
import DeviceControls from './DeviceControls.vue'
import { api, errorMessage, login, type Session } from './api'

type Event = {
  boot_id: string
  sequence: string
  type: string
  observed_at: string
  alert_id?: string
  detector?: string
  score?: number
  threshold?: number
  rule_id?: number
  status?: string
  can_correct?: boolean
}
type Snapshot = {
  score_samples?: { detector: string; timestamp_ns: string; score: number; threshold: number; alert: boolean }[]
  capture_active?: boolean
  capture_error?: string
  pst_error?: string
  som_error?: string
  captured_packets?: string
  processed_packets?: string
  kernel_losses?: string
  ring_losses?: string
  capture_queue_losses?: string
  score_queue_losses?: string
  dropped_events?: string
  filter?: { configured: boolean; enabled: boolean; policy_ready: boolean; hooks_active: boolean }
  automatic_rules?: { rule_id: number; packets_matched: string }[]
}
type Device = {
  device_id: string
  boot_id?: string
  online: boolean
  last_contact?: string
  snapshot?: Snapshot
  events?: Event[]
  capabilities?: string[]
  commands?: InstanceType<typeof DeviceControls>['$props']['commands']
}

const user = ref('')
const password = ref('')
const session = ref<Session>()
const deviceId = ref('')
const device = ref<Device>()
const error = ref('')
const connecting = ref(false)
const refreshing = ref(false)
const screen = ref('capture')
const controls = ref<InstanceType<typeof DeviceControls>>()

async function connect() {
  connecting.value = true
  error.value = ''
  try {
    session.value = await login(user.value, password.value)
    deviceId.value = session.value.devices[0] ?? ''
  } catch (reason) {
    error.value = errorMessage(reason)
  } finally {
    password.value = ''
    connecting.value = false
  }
}

async function refresh() {
  if (!deviceId.value || refreshing.value) return
  const requested = deviceId.value
  refreshing.value = true
  try {
    const response = await api<Device>(`/api/devices/${encodeURIComponent(requested)}`)
    if (deviceId.value === requested) {
      device.value = response
      error.value = ''
    }
  } catch (reason) {
    error.value = errorMessage(reason)
  } finally {
    refreshing.value = false
  }
}

watch(deviceId, () => {
  device.value = undefined
  void refresh()
})
let poll: number
onMounted(() => { poll = window.setInterval(refresh, 2000) })
onUnmounted(() => window.clearInterval(poll))

const snapshot = computed(() => device.value?.snapshot)
const alerts = computed(() => {
  const links = new Map<string, number>()
  const rules = new Map<string, string>()
  const events = device.value?.events ?? []
  for (const event of events) {
    if (event.type === 'rule_linked' && event.rule_id != null) {
      links.set(`${event.boot_id}/${event.alert_id}`, event.rule_id)
    } else if (event.type === 'rule_status' && event.status) {
      rules.set(`${event.boot_id}/${event.rule_id}`, event.status)
    }
  }
  return events.filter(event => event.type === 'alert').reverse().map(event => {
    const rule = links.get(`${event.boot_id}/${event.alert_id}`)
    return { ...event, rule, ruleStatus: rules.get(`${event.boot_id}/${rule}`) }
  })
})
async function openRule(rule: number) {
  screen.value = 'policy'
  await nextTick()
  const anchor = document.getElementById(`automatic-rule-${rule}`)
  anchor?.focus()
}
const ruleStates: Record<string, string> = {
  applied: 'Подтверждено', pending: 'Ожидает подтверждения', cleared: 'Удалено', rejected: 'Отклонено',
}
</script>

<template>
  <header><h1>Kohmar Firewall</h1><span v-if="session">{{ session.user }}</span></header>
  <main>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <form v-if="!session" class="panel login" @submit.prevent="connect">
      <h2>Вход</h2>
      <label>Имя пользователя <input v-model="user" required autocomplete="username"></label>
      <label>Пароль <input v-model="password" type="password" required autocomplete="current-password"></label>
      <button :disabled="connecting">Войти</button>
    </form>
    <template v-else>
      <nav aria-label="Разделы">
        <button v-for="(label, value) in { capture: 'Захват и тревоги', policy: 'Политика', settings: 'Настройки и обучение', som: 'SOM', experiments: 'Эксперименты' }"
                :key="value" :aria-pressed="screen === value" @click="screen = value">{{ label }}</button>
      </nav>
      <Experiments v-if="screen === 'experiments'" />
      <section v-else class="panel" aria-labelledby="device-heading">
        <h2 id="device-heading">Устройства и захват</h2>
        <p v-if="!session.devices.length">В этой учётной записи нет доступных устройств.</p>
        <label v-else>Устройство
          <select v-model="deviceId">
            <option v-for="id in session.devices" :key="id" :value="id">{{ id }}</option>
          </select>
        </label>
        <dl v-if="device" class="facts">
          <div><dt>Связь</dt><dd>{{ device.online && !error ? 'На связи' : 'Недоступно' }}</dd></div>
          <div><dt>Последний контакт</dt><dd>{{ device.last_contact ?? 'Нет данных' }}</dd></div>
          <div><dt>Захват</dt><dd>{{ snapshot ? (snapshot.capture_active ? 'Активен' : 'Остановлен') : 'Нет данных' }}</dd></div>
          <div><dt>Фильтрация</dt><dd>{{ snapshot?.filter ? (snapshot.filter.enabled ? 'Включена' : 'Выключена') : 'Не подтверждена' }}</dd></div>
          <div><dt>Пакеты захвачены / обработаны</dt><dd>{{ snapshot?.captured_packets ?? '—' }} / {{ snapshot?.processed_packets ?? '—' }}</dd></div>
          <div><dt>Потери ядра / кольца</dt><dd>{{ snapshot?.kernel_losses ?? '—' }} / {{ snapshot?.ring_losses ?? '—' }}</dd></div>
          <div><dt>Потери очередей захвата / оценок</dt><dd>{{ snapshot?.capture_queue_losses ?? '—' }} / {{ snapshot?.score_queue_losses ?? '—' }}</dd></div>
          <div><dt>Потери событий</dt><dd>{{ snapshot?.dropped_events ?? '—' }}</dd></div>
        </dl>
        <p v-if="snapshot?.capture_error" class="error">Захват. {{ snapshot.capture_error }}</p>
        <p v-if="snapshot?.pst_error" class="error">PST. {{ snapshot.pst_error }}</p>
        <p v-if="snapshot?.som_error" class="error">SOM. {{ snapshot.som_error }}</p>
        <p v-if="snapshot && (!device?.online || error)">Показано последнее состояние, полученное от устройства.</p>
      </section>
      <DeviceControls v-if="screen !== 'experiments'" ref="controls" :user="session.user" :id="deviceId" :online="device?.online === true && !error"
                      :operator="session.operator" :supported="device?.capabilities?.includes('commands') === true"
                      :boot="device?.boot_id" :snapshot="snapshot" :commands="device?.commands" :screen="screen" />
      <section v-if="screen === 'capture'" class="panel" aria-labelledby="alerts-heading">
        <h2 id="alerts-heading">Тревоги PST/SOM</h2>
        <ScoreTimeline v-if="snapshot?.score_samples?.length" :points="snapshot.score_samples" :selected="-1" />
        <p v-if="!alerts.length">Тревог нет.</p>
        <div v-else class="scroll">
          <table>
            <thead><tr><th>Тревога</th><th>Время</th><th>Детектор</th><th>Оценка</th><th>Порог</th><th>Правило</th><th>Статус</th><th>Коррекция</th></tr></thead>
            <tbody><tr v-for="event in alerts" :key="`${event.boot_id}/${event.sequence}`">
              <td>{{ event.alert_id }}</td><td>{{ event.observed_at }}</td><td>{{ event.detector?.toUpperCase() }}</td>
              <td>{{ event.score }}</td><td>{{ event.threshold }}</td>
              <td><button v-if="event.rule != null && event.boot_id === device?.boot_id &&
                snapshot?.automatic_rules?.some(rule => rule.rule_id === event.rule)"
                @click="openRule(event.rule)">Правило {{ event.rule }}</button><span v-else>{{ event.rule ?? '—' }}</span></td>
              <td>{{ event.ruleStatus ? ruleStates[event.ruleStatus] : '—' }}</td>
              <td><button v-if="event.can_correct" :disabled="!session.operator || !device?.online ||
                event.boot_id !== device?.boot_id || !device?.capabilities?.includes('commands')"
                @click="controls?.send('correct', { alert_id: event.alert_id, boot_id: event.boot_id })">Ложная тревога</button></td>
            </tr></tbody>
          </table>
        </div>
      </section>
    </template>
  </main>
</template>
