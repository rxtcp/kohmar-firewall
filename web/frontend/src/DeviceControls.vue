<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, errorMessage, HttpError, json } from './api'

type Rule = {
  rule_id?: number
  direction: number
  source?: string
  destination?: string
  source_name?: string
  destination_name?: string
  source_port?: number
  destination_port?: number
  protocol: number
  verdict: number
  priority?: number
  packets_matched?: string
  covered_by?: number
}
type Command = {
  command_id: string
  type: string
  status: string
  created_at: string
  observed_at?: string
  detail?: string
  result?: { detail?: string; weights?: number[]; score?: number }
}
type Live = {
  policy?: { desired?: Rule[]; confirmed?: Rule[]; inactive_dns?: Rule[]; version?: string; confirmation_age_ms?: string; issue?: string }
  settings?: Record<string, number | boolean>
  training?: { tcp_recording: boolean; som_recording: boolean; saving: boolean }
  som?: { rows: number; columns: number; version: string; scores: number[]; winner?: number }
  automatic_rules?: { rule_id: number; packets_matched: string }[]
  filter?: { enabled: boolean }
  command_journal_available?: boolean
}

const props = defineProps<{
  user: string; id: string; online: boolean; operator: boolean; supported: boolean; boot?: string
  snapshot?: Live; commands?: Record<string, Command>; screen: string
}>()
const error = ref('')
const submitted = ref('')
const submitting = ref(false)
const canSend = computed(() => props.online && props.operator && props.supported && props.snapshot?.command_journal_available)
const order = computed(() => Object.values(props.commands ?? {}).slice().reverse())
const policy = computed(() => props.snapshot?.policy)
const cellCommand = ref('')
const cell = computed(() => props.commands?.[cellCommand.value]?.result)
const baseRule = (): Rule => ({ direction: 1, verdict: 0, protocol: 0 })
const rule = ref<Rule>(baseRule())
const selectedVersion = ref('')
const form = ref<Record<string, number | boolean>>({})
const recordingProtocol = ref(1)
const flowLabel = ref(0)
const append = ref(true)

const fields: Record<string, string> = {
  tcp_depth: 'Глубина PST', tcp_threshold: 'Порог PST', tcp_ports: 'Порты реакции PST (1–3)',
  tcp_rules: 'Автоматические правила PST', flow_window: 'Размер окна SOM', flow_threshold: 'Порог SOM',
  flow_rules: 'Автоматические правила SOM', tcp_feedback: 'Коэффициент коррекции PST',
  som_iterations: 'Итерации SOM', som_radius: 'Радиус SOM', som_rate: 'Скорость обучения SOM',
}
const states: Record<string, string> = {
  queued: 'В очереди', delivered: 'Отправлено', pending: 'Ожидает подтверждения',
  applied: 'Подтверждено', rejected: 'Отклонено', expired: 'Истёк срок',
}

watch(() => props.id, () => {
  form.value = {}
  rule.value = baseRule()
  selectedVersion.value = ''
  error.value = submitted.value = cellCommand.value = ''
})
watch(() => props.snapshot?.settings, (settings) => {
  if (settings && !Object.keys(form.value).length) form.value = { ...settings }
})

async function send(type: string, parameters: Record<string, unknown> = {}) {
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

function edit(row: Rule) {
  rule.value = {
    ...row, source: named(row.source_name) || row.source || '',
    destination: named(row.destination_name) || row.destination || '',
  }
  selectedVersion.value = policy.value?.version ?? ''
}

function named(name?: string) { return name && name !== '-' ? name : '' }

function resetRule() {
  rule.value = baseRule()
  selectedVersion.value = ''
}

async function saveRule() {
  const { rule_id, source_port, destination_port, ...criteria } = rule.value
  const type = rule_id ? 'policy_edit' : 'policy_create'
  if (await send(type, { rule_id, version: selectedVersion.value || policy.value?.version,
    rule: { ...criteria, priority: Number.isInteger(criteria.priority) ? criteria.priority : null, source_port: Number.isInteger(source_port) ? source_port : null,
      destination_port: Number.isInteger(destination_port) ? destination_port : null } })) resetRule()
}

async function selectCell(index: number) {
  const width = props.snapshot?.som?.columns
  if (width) cellCommand.value = await send('som_cell', { row: Math.floor(index / width), column: index % width })
}

defineExpose({ send })
</script>

<template>
  <div v-if="id">
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <p v-if="submitted" role="status">Команда принята сервером. {{ submitted }}</p>
    <section v-if="screen === 'policy'" class="panel">
      <h2>Политика</h2>
      <p v-if="!policy?.version">Желаемая политика ещё не получена.</p>
      <p v-else>Версия <code>{{ policy.version }}</code></p>
      <p v-if="policy?.issue" class="error">{{ policy.issue }}</p>
      <p v-if="policy?.confirmation_age_ms">Возраст подтверждения при последнем контакте
        {{ policy.confirmation_age_ms }} мс.</p>
      <div class="actions">
        <button :disabled="!canSend || submitting" @click="send('policy_sync')">Сверить политику и DNS</button>
        <button v-if="snapshot?.filter" :disabled="!canSend || submitting"
                @click="send('filter', { enabled: !snapshot.filter.enabled })">
          {{ snapshot.filter.enabled ? 'Остановить фильтрацию' : 'Включить фильтрацию' }}
        </button>
      </div>
      <div v-for="group in [{ title: 'Желаемые правила', rows: policy?.desired, edit: true },
                            { title: 'Подтверждённые правила', rows: policy?.confirmed, edit: false },
                            { title: 'Неактивные DNS-селекторы', rows: policy?.inactive_dns, edit: false, inactive: true }]"
           :key="group.title" class="scroll">
        <h3>{{ group.title }}</h3>
        <p v-if="!group.rows?.length">Нет записей.</p>
        <table v-else>
          <thead><tr><th>ID</th><th>Приоритет</th><th>Направление</th><th>Источник</th><th>Назначение</th>
            <th>Протокол</th><th>Вердикт</th><th>Статус</th><th v-if="group.edit || group.inactive">Действия</th></tr></thead>
          <tbody><tr v-for="(row, index) in group.rows" :key="row.rule_id ?? index">
            <td>{{ row.rule_id ?? '—' }}</td><td>{{ row.priority }}</td><td>{{ row.direction === 1 ? 'Вход' : 'Выход' }}</td>
            <td>{{ named(row.source_name) || row.source || 'Любой' }} · {{ row.source_port ?? 'Любой' }}</td>
            <td>{{ named(row.destination_name) || row.destination || 'Любой' }} · {{ row.destination_port ?? 'Любой' }}</td>
            <td>{{ ['Любой', 'TCP', 'UDP', 'ICMP'][row.protocol] }}</td><td>{{ row.verdict ? 'Accept' : 'Drop' }}</td>
            <td>{{ row.covered_by ? `Перекрыто правилом ${row.covered_by}`
              : row.packets_matched != null ? `Совпадений ${row.packets_matched}` : '—' }}</td>
            <td v-if="group.inactive"><button :disabled="!canSend || submitting"
                @click="send('policy_remove', { version: policy?.version, inactive: row })">Удалить селектор</button></td>
            <td v-else-if="group.edit">
              <button :disabled="!canSend" @click="edit(row)">Изменить {{ row.rule_id }}</button>
              <button :disabled="!canSend || submitting"
                      @click="send('policy_remove', { version: policy?.version, rule_id: row.rule_id })">Удалить {{ row.rule_id }}</button>
            </td>
          </tr></tbody>
        </table>
      </div>
      <form class="editor" @submit.prevent="saveRule">
        <h3>{{ rule.rule_id ? `Изменить правило ${rule.rule_id}` : 'Новое правило' }}</h3>
        <div class="fields">
          <label>Направление <select v-model.number="rule.direction"><option :value="1">Вход</option><option :value="2">Выход</option></select></label>
          <label>Протокол <select v-model.number="rule.protocol"><option v-for="(p, index) in ['Любой', 'TCP', 'UDP', 'ICMP']" :key="p" :value="index">{{ p }}</option></select></label>
          <label>Вердикт <select v-model.number="rule.verdict"><option :value="0">Drop</option><option :value="1">Accept</option></select></label>
          <label>Источник (IPv4 или DNS) <input v-model="rule.source" maxlength="253"></label>
          <label>Порт источника <input v-model.number="rule.source_port" type="number" min="0" max="65535"></label>
          <label>Назначение (IPv4 или DNS) <input v-model="rule.destination" maxlength="253"></label>
          <label>Порт назначения <input v-model.number="rule.destination_port" type="number" min="0" max="65535"></label>
          <label>Приоритет <input v-model.number="rule.priority" type="number" min="1" max="2147483647"
                                 :disabled="!!rule.rule_id && !!(named(rule.source_name) || named(rule.destination_name))"></label>
        </div>
        <button :disabled="!canSend || submitting || !policy?.version">{{ rule.rule_id ? 'Сохранить правило' : 'Создать правило' }}</button>
        <button v-if="rule.rule_id" type="button" @click="resetRule">Отменить редактирование</button>
      </form>
      <h3>Автоматические правила</h3>
      <p v-if="snapshot?.automatic_rules?.length">Срок жизни в ядре до 10 минут. Закрытие сокета владельца удаляет его правила.</p>
      <p v-if="!snapshot?.automatic_rules?.length">Нет активных правил.</p>
      <ul v-else><li v-for="entry in snapshot.automatic_rules" :id="`automatic-rule-${entry.rule_id}`" :key="entry.rule_id" tabindex="-1">
        Правило {{ entry.rule_id }}, совпадений {{ entry.packets_matched }}
        <button :disabled="!canSend || submitting" @click="send('revoke', { boot_id: boot, rule_id: entry.rule_id })">Отозвать</button>
      </li></ul>
    </section>
    <section v-if="screen === 'settings'" class="panel">
      <h2>Настройки и обучение</h2>
      <p v-if="!snapshot?.settings">Настройки ещё не получены.</p>
      <form v-else @submit.prevent="send('settings', form)">
        <div class="fields">
          <label v-for="(label, name) in fields" :key="name">{{ label }}
            <input v-if="typeof form[name] === 'boolean'" v-model="form[name]" type="checkbox">
            <input v-else v-model.number="form[name]" type="number" :step="name === 'som_rate' || name === 'tcp_feedback' ? '0.01' : '1'" required>
          </label>
        </div>
        <button :disabled="!canSend || submitting">Сохранить настройки</button>
        <button type="button" @click="form = { ...snapshot.settings }">Восстановить наблюдаемые значения</button>
      </form>
      <h3>Запись выборок</h3>
      <label>Профиль PST <select v-model.number="recordingProtocol">
        <option v-for="(name, index) in ['HTTP', 'HTTPS', 'FTP', 'SSH', 'Telnet', 'Все', 'Другие']" :key="name" :value="index + 1">{{ name }}</option>
      </select></label>
      <label>Метка SOM <input v-model.number="flowLabel" type="number" min="0"></label>
      <label class="inline"><input v-model="append" type="checkbox"> Дополнить выборку</label>
      <p v-if="snapshot?.training?.tcp_recording">PST записывает последовательности.</p>
      <p v-if="snapshot?.training?.som_recording">SOM записывает окна.</p>
      <p v-if="snapshot?.training?.saving">Сохранение выборки выполняется.</p>
      <div class="actions">
        <button :disabled="!canSend || submitting || snapshot?.training?.tcp_recording" @click="send('tcp_start', { protocol: recordingProtocol })">Начать PST</button>
        <button :disabled="!canSend || submitting || !snapshot?.training?.tcp_recording" @click="send('tcp_stop', { append })">Сохранить PST</button>
        <button :disabled="!canSend || submitting || snapshot?.training?.som_recording" @click="send('som_start', { label: flowLabel })">Начать SOM</button>
        <button :disabled="!canSend || submitting || !snapshot?.training?.som_recording" @click="send('som_stop', { append })">Сохранить SOM</button>
        <button :disabled="!canSend || submitting" @click="send('training_cancel')">Отменить запись</button>
      </div>
    </section>
    <section v-if="screen === 'som'" class="panel">
      <h2>Карта SOM</h2>
      <p v-if="!snapshot?.som?.scores.length">Модель недоступна.</p>
      <template v-else>
        <p>Версия {{ snapshot.som.version }}, {{ snapshot.som.rows }} × {{ snapshot.som.columns }}</p>
        <div class="som-grid" :style="{ gridTemplateColumns: `repeat(${snapshot.som.columns}, minmax(2.4rem, 1fr))` }">
          <button v-for="(value, index) in snapshot.som.scores" :key="index"
                  :aria-label="`Ячейка ${Math.floor(index / snapshot.som.columns) + 1}, ${index % snapshot.som.columns + 1}`"
                  :class="{ winner: snapshot.som.winner === index }" :disabled="!canSend || submitting"
                  @click="selectCell(index)">{{ value.toFixed(1) }}</button>
        </div>
        <p v-if="cell?.weights">Оценка {{ cell.score }}. Веса {{ cell.weights.join(', ') }}</p>
      </template>
    </section>
    <section v-if="order.length" class="panel scroll">
      <h2>Журнал команд</h2>
      <table>
        <thead><tr><th>Команда</th><th>Создана</th><th>Результат</th><th>Диагностика</th></tr></thead>
        <tbody><tr v-for="command in order" :key="command.command_id">
          <td>{{ command.type }} <code>{{ command.command_id }}</code></td><td>{{ command.created_at }}</td><td>{{ states[command.status] }}</td>
          <td>{{ command.result?.detail || command.detail }}</td>
        </tr></tbody>
      </table>
    </section>
  </div>
</template>
