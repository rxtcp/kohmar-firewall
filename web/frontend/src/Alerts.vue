<script setup lang="ts">
import { computed, nextTick, ref, useId, watch } from 'vue'
import type { Device, LinkedAlert } from './device'
import { localTime } from './format'
import Icon from './Icon.vue'

const props = defineProps<{ preview: boolean; alerts: LinkedAlert[]; device?: Device; canCorrect: boolean }>()
const emit = defineEmits<{ send: [type:string, params:Record<string,unknown>]; all: []; rule: [id: number]; correct: [event: LinkedAlert]; som: [cell: number, version: string] }>()
const detail = ref<HTMLElement>()
const title = ref<HTMLHeadingElement>()
const detailId = useId()
const selectedKey = ref('')
const trigger = ref<HTMLButtonElement>()
const selected = computed(() => props.alerts.find(event => key(event) === selectedKey.value))
function key(event: LinkedAlert) { return event.boot_id + '/' + event.sequence }
const range = computed(() => Math.max(100, selected.value?.score ?? 0, selected.value?.threshold ?? 0))
const cell = computed(() => {
  const winner = selected.value?.features?.winner
  const version = selected.value?.features?.model_version
  const model = props.device?.snapshot?.som
  const index = Number(winner)
  if (winner == null || version == null || !model || String(version) !== model.version ||
      !Number.isInteger(index) || index < 0 || index >= model.scores.length) return undefined
  return { index, version: model.version }
})
const permanent = ref(false)
const labels: Record<string,string> = {
  states:'Последние коды состояний TCP', state_count:'Длина последовательности', source_port:'Порт источника',
  destination_port:'Порт назначения', predictor:'Модель PST', winner:'Номер ячейки SOM', model_version:'Версия карты',
  packets:'Пакетов в окне', size_average:'Средний размер пакета', new_tcp:'Новых соединений TCP',
  udp:'UDP', icmp:'ICMP', sources:'Различных адресов источника', low_activity:'Малоактивные соединения',
  small:'Маленькие пакеты', large:'Большие пакеты', packets_per_second:'Пакетов в секунду',
}
const current = computed(()=>selected.value?.boot_id === props.device?.boot_id && props.canCorrect)
const automatic = computed(()=>props.device?.snapshot?.automatic_rules?.find(r=>r.rule_id === selected.value?.rule &&
  selected.value?.boot_id === props.device?.boot_id))
const similar = computed(()=>props.alerts.filter(row=>row !== selected.value &&
  (row.boot_id !== selected.value?.boot_id || row.sequence !== selected.value?.sequence) &&
  row.detector === selected.value?.detector && row.target?.source === selected.value?.target?.source &&
  row.target?.destination === selected.value?.target?.destination))
function reviewer(event:LinkedAlert) {
  return Object.values(props.device?.commands ?? {}).find(c=>c.type === 'confirm_alert' && c.status === 'applied' &&
      c.parameters?.boot_id === event.boot_id && c.parameters.alert_id === event.alert_id)?.operator
}
async function show(event: LinkedAlert, source?: EventTarget | null) {
  if (source instanceof HTMLButtonElement) trigger.value = source
  selectedKey.value = key(event)
  permanent.value = false
  await nextTick()
  if (detail.value instanceof HTMLDialogElement && !detail.value.open) detail.value.showModal()
  title.value?.focus()
}
function resetDetail() {
  selectedKey.value = ''
  permanent.value = false
  if (trigger.value?.isConnected) trigger.value.focus()
}
function closeDetail() {
  if (detail.value instanceof HTMLDialogElement && detail.value.open) detail.value.close()
  else resetDetail()
}
function submit(type:string,params:Record<string,unknown>) {
  closeDetail()
  emit('send',type,params)
}
const detector = ref('')
const status = ref('')
const query = ref('')
const page = ref(0)
const size = 25
const states: Record<string, string> = {
  applied: 'Подтверждено', pending: 'Ожидает подтверждения', cleared: 'Удалено', rejected: 'Отклонено',
}
const filtered = computed(() => props.alerts.filter(event =>
  (!detector.value || event.detector === detector.value) &&
  (!status.value || (event.ruleStatus ?? 'unknown') === status.value) &&
  (!query.value || event.alert_id?.includes(query.value) || String(event.rule ?? '').includes(query.value))))
const last = computed(() => Math.max(0, Math.ceil(filtered.value.length / size) - 1))
const rows = computed(() => props.preview ? props.alerts.slice(0, 5) : filtered.value.slice(page.value * size, (page.value + 1) * size))
watch([detector, status, query], () => { page.value = 0 })
watch(last, () => { page.value = Math.min(page.value, last.value) })
</script>

<template>
  <section class="panel alerts" :class="{ 'alerts-workspace': !preview }">
    <div class="alert-list">
    <div class="panel-title">
      <h2>{{ preview ? 'Последние тревоги' : 'Журнал тревог' }}</h2>
      <button v-if="preview" class="link" @click="$emit('all')">Все тревоги <Icon name="arrow" :size="16" /></button>
      <span v-else class="tag">Найдено {{ filtered.length }}</span>
    </div>
    <div v-if="!preview" class="fields">
      <label>Детектор
        <select v-model="detector"><option value="">Все</option><option value="pst">PST</option><option value="som">SOM</option></select>
      </label>
      <label>Статус правила
        <select v-model="status"><option value="">Все</option>
          <option v-for="(label, name) in states" :key="name" :value="name">{{ label }}</option>
          <option value="unknown">Без статуса</option>
        </select>
      </label>
      <label>Поиск по номеру<input v-model.trim="query" type="search" placeholder="Тревога или правило"></label>
    </div>
    <div v-if="!alerts.length" class="empty">
      <Icon name="alert" :size="27" /><b>Тревог нет.</b>
      <span>Здесь появятся срабатывания детекторов и связанные с ними правила.</span>
    </div>
    <div v-else-if="!rows.length" class="empty">
      <b>Тревог по этим условиям нет.</b>
      <button @click="query = detector = status = ''">Сбросить фильтры</button>
    </div>
    <div v-else class="scroll">
      <table>
        <thead><tr><th>Тревога</th><th>Время</th><th>Детектор</th><th>Оценка / порог</th><th>Правило</th><th>Статус правила</th><th>Коррекция</th></tr></thead>
        <tbody><tr v-for="event in rows" :key="key(event)" :class="{ selected: selectedKey === key(event) }">
          <td><button class="link" :aria-expanded="selectedKey === key(event)" :aria-controls="selectedKey === key(event) ? detailId : undefined" @click="show(event, $event.currentTarget)">#{{ event.alert_id }}</button>
            <small v-if="reviewer(event)">Подтвердил {{ reviewer(event) }}</small></td><td :title="event.observed_at">{{ localTime(event.observed_at) }}</td>
          <td><span class="tag" :class="event.detector">{{ event.detector?.toUpperCase() }}</span></td>
          <td><b class="bad">{{ event.score }}</b> / {{ event.threshold }}</td>
          <td><button v-if="event.rule != null && event.boot_id === device?.boot_id &&
            device?.snapshot?.automatic_rules?.some(rule => rule.rule_id === event.rule)"
            class="link" @click="$emit('rule', event.rule)">Правило {{ event.rule }}</button><span v-else>{{ event.rule ?? '—' }}</span></td>
          <td><span v-if="event.ruleStatus" class="tag" :class="event.ruleStatus">{{ states[event.ruleStatus] ?? event.ruleStatus }}</span>
            <span v-else>—</span></td>
          <td><button v-if="event.can_correct" :disabled="!canCorrect || event.boot_id !== device?.boot_id"
              @click="$emit('correct', event)">Ложная тревога</button><span v-else>—</span></td>
        </tr></tbody>
      </table>
    </div>
    <div v-if="!preview && last" class="actions">
      <button :disabled="page === 0" @click="page--">Назад</button>
      {{ page + 1 }} из {{ last + 1 }}
      <button :disabled="page === last" @click="page++">Далее</button>
    </div>
    </div>
    <component v-if="selected" :is="preview ? 'dialog' : 'section'" ref="detail" class="alert-detail"
      :id="detailId" :aria-labelledby="detailId + '-title'" @close="resetDetail">
        <div class="panel-title"><h2 ref="title" :id="detailId + '-title'" tabindex="-1">Тревога #{{ selected.alert_id }}</h2>
          <button aria-label="Закрыть" class="icon" @click="closeDetail"><Icon name="close"/></button></div>
        <p>{{ selected.detector?.toUpperCase() }} · {{ localTime(selected.observed_at) }} · {{ selected.detector === 'pst' ? 'Проверка последовательности состояний TCP' : 'Оценка окна трафика по карте SOM' }}</p>
        <div v-if="selected.score != null && selected.threshold != null" class="alert-rating">
          <div class="panel-title"><b>Оценка {{ selected.score }}</b><span>Порог {{ selected.threshold }}</span></div>
          <div class="rating-track" aria-hidden="true">
            <span :style="{ width: (100 * selected.score / range) + '%' }"></span>
            <i :style="{ left: (100 * selected.threshold / range) + '%' }"></i>
          </div>
        </div>
        <dl><template v-for="(value,key) of selected.features" :key="key"><dt>{{ labels[key] ?? key }}</dt>
          <dd>{{ key === 'predictor' ? ['—','HTTP','FTP','HTTPS','SSH','Telnet','Общая'][Number(value)] : value }}</dd>
        </template></dl>
        <p v-if="!selected.features">Признаки не переданы устройством.</p>
        <p v-if="selected.target">Цель реакции · {{ selected.target.direction === 1 ? 'Вход' : 'Выход' }} ·
          {{ ['Любой протокол','TCP','UDP','ICMP'][selected.target.protocol] }} ·
          {{ selected.target.source }}:{{ selected.target.source_port ?? '*' }} → {{ selected.target.destination }}:{{ selected.target.destination_port ?? '*' }}</p>
        <p v-if="selected.ruleStatus">Правило <b>{{ states[selected.ruleStatus] ?? selected.ruleStatus }}</b></p>
        <p v-if="automatic">Активное правило {{ automatic.rule_id }} · совпадений {{ automatic.packets_matched }}
          <span v-if="automatic.estimated_seconds_left != null"> · осталось около {{ automatic.estimated_seconds_left }} с</span></p>
        <p v-if="reviewer(selected)">Тревогу подтвердил {{ reviewer(selected) }}.</p>
        <div class="actions">
          <button v-if="cell" class="link" @click="emit('som', cell.index, cell.version)">Открыть ячейку SOM</button>
          <button class="primary" v-if="device?.capabilities?.includes('alert_review') && !reviewer(selected)" :disabled="!current"
            @click="submit('confirm_alert',{boot_id:selected.boot_id,alert_id:selected.alert_id})">Подтвердить тревогу</button>
          <button v-if="selected.can_correct" :disabled="!current" @click="closeDetail();$emit('correct',selected)">Ложная тревога</button>
          <button v-if="automatic" :disabled="!current" @click="submit('revoke',{boot_id:selected.boot_id,rule_id:automatic.rule_id})">Отозвать правило</button>
          <button v-if="selected.target?.source && selected.target.destination" :disabled="!current || !device?.snapshot?.policy?.version"
            @click="permanent=!permanent">Создать постоянное правило</button>
        </div>
        <div v-if="permanent" class="notice">Блокировать указанную цель без срока действия? Звёздочка означает любой порт.
          <button class="danger" :disabled="!current || !device?.snapshot?.policy?.version" @click="submit('policy_create',
            {version:device?.snapshot?.policy?.version, rule:selected.target})">Подтвердить блокировку</button></div>
        <details><summary>Похожие тревоги · {{ similar.length }}</summary>
          <p>Тот же детектор и та же пара адресов, если они известны.</p>
          <button v-for="row of similar.slice(0,10)" :key="row.boot_id+row.sequence" class="link" @click="show(row)">#{{ row.alert_id }} · {{ localTime(row.observed_at) }}</button>
        </details>
    </component>
    <div v-else-if="!preview && rows.length" class="empty alert-detail">
      <Icon name="alert" :size="26" />
      <b>Выберите тревогу</b>
      <p>Здесь откроются оценка, признаки и состояние правила.</p>
    </div>
  </section>
</template>
<style scoped>
.alerts-workspace { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.12fr); align-items: start; gap: var(--gap); background: transparent; border: 0; padding: 0; box-shadow: none }
.alerts-workspace > * { margin: 0 }
.alerts-workspace .alert-list, section.alert-detail, div.alert-detail { min-width: 0; background: white; border: 1px solid var(--border); border-radius: 11px; padding: var(--pad) }
.alert-list > * + *, .alert-detail > * + * { margin-top: 12px }
.alerts-workspace .fields { grid-template-columns: repeat(auto-fit, minmax(min(100%, 8rem), 1fr)) }
.alert-list tr.selected { background: var(--accent-soft) }
.alert-rating { padding: .9rem; background: #eef5f1; border-radius: 8px }
.rating-track { position: relative; height: 9px; margin-top: .65rem; border-radius: 6px; background: #dce8e2 }
.rating-track span { height: 100%; display: block; background: var(--comparison-candidate); border-radius: inherit }
.rating-track i { position: absolute; top: -3px; height: 15px; border-left: 2px dashed #76440a }
@media (max-width: 1050px) { .alerts-workspace { grid-template-columns: minmax(0, 1fr) } }

dl {display:grid;grid-template-columns: minmax(0,1.4fr) minmax(0,1fr);gap:6px; font-size:.9rem}
dd {text-align:right;font-weight:650;overflow-wrap:anywhere;margin:0}
details {margin-top:16px}
</style>
