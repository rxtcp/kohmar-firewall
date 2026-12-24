<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Rule, Snapshot, SendCommand } from './device'
import { builder, protocols, preview } from './policy'
import Icon from './Icon.vue'

const props = defineProps<{ advanced:boolean; snapshot?: Snapshot; boot?: string; modes: boolean; ready: boolean; send: SendCommand }>()
const editor = ref<HTMLFormElement>()
const policy = computed(() => props.snapshot?.policy)
const baseRule = (): Rule => ({ direction: 1, verdict: 0, protocol: 0 })
const rule = ref<Rule>(baseRule())
const selectedVersion = ref('')
const packet = ref<Rule>({ ...baseRule(), protocol:1,source_port:49152,destination_port:443 })
const decision = computed(()=>preview(props.snapshot,packet.value))
const desired = computed(()=>(policy.value?.desired ?? []).slice().sort((a,b)=>
    (a.priority ?? a.rule_id!) - (b.priority ?? b.rule_id!) || a.rule_id! - b.rule_id!))
const kernelRules = computed(() => new Map(policy.value?.confirmed?.map(row => [row.rule_id, row])))
function kernelStatus(row: Rule) {
  if (!policy.value?.confirmed) return 'Нет снимка'
  const applied = kernelRules.value.get(row.rule_id)
  if (!applied) return 'Нет в снимке'
  const criteria = ['direction', 'source', 'destination', 'source_port', 'destination_port', 'protocol', 'verdict'] as const
  const same = criteria.every(key => (row[key] ?? null) === (applied[key] ?? null)) &&
    (row.priority ?? row.rule_id) === (applied.priority ?? applied.rule_id) && (row.enabled !== false) === (applied.enabled !== false)
  return same ? 'Совпадает' : 'Различается'
}
const check = computed(()=>builder(rule.value,desired.value,props.advanced))
const dragged = ref<number>()
const dragVersion = ref('')
function start(index:number) {
  dragged.value = index
  dragVersion.value = policy.value?.version ?? ''
}
function move(from:number|undefined,to:number) {
  if (!props.ready || from == null || from === to || !props.advanced || !policy.value?.version) return
  const order = desired.value.map(r=>r.rule_id)
  if (dragged.value != null && dragVersion.value !== policy.value.version) return
  order.splice(to,0,order.splice(from,1)[0])
  void props.send('policy_reorder',{order,version:policy.value.version})
}
function toggle(row:Rule) {
  void props.send('policy_edit',{rule_id:row.rule_id,version:policy.value?.version,rule:{ ...row,
    source:named(row.source_name)||row.source,destination:named(row.destination_name)||row.destination,
    enabled:row.enabled === false }})
}
function edit(row: Rule) {
  rule.value = {
    ...row, source: named(row.source_name) || row.source || '',
    destination: named(row.destination_name) || row.destination || '',
  }
  selectedVersion.value = policy.value?.version ?? ''
  editor.value?.querySelector('select')?.focus()
}

function named(name?: string) { return name && name !== '-' ? name : '' }

function resetRule() {
  rule.value = baseRule()
  selectedVersion.value = ''
}

async function saveRule() {
  if(check.value.error) return
  const { rule_id, source_port, destination_port, ...criteria } = rule.value
  const type = rule_id ? 'policy_edit' : 'policy_create'
  if (await props.send(type, { rule_id, version: selectedVersion.value || policy.value?.version,
    rule: { ...criteria, priority: Number.isInteger(criteria.priority) ? criteria.priority : null, source_port: Number.isInteger(source_port) ? source_port : null,
      destination_port: Number.isInteger(destination_port) ? destination_port : null } })) resetRule()
}

</script>

<template>
  <div class="policy-workspace">
    <section class="panel">
      <div class="panel-title">
        <h2>Правила устройства</h2>
        <button class="primary" :disabled="!ready || !policy?.version"
          @click="resetRule(); editor?.querySelector('select')?.focus()"><Icon name="plus" />Добавить правило</button>
        <div class="actions">
          <button :disabled="!ready" @click="send('policy_sync')"><Icon name="refresh" :size="16" /> Сверить политику и DNS</button>
          <button v-if="!modes && snapshot?.filter" :class="snapshot.filter.enabled ? 'danger' : 'primary'" :disabled="!ready"
                  @click="send('filter', { enabled: !snapshot.filter.enabled })">
            {{ snapshot.filter.enabled ? 'Остановить фильтрацию' : 'Включить фильтрацию' }}
          </button>
        </div>
      </div>
      <p v-if="!policy?.version">Желаемая политика ещё не получена.</p>
      <details v-else>
        <summary>Версия политики и подтверждение</summary>
        <p>Версия <code>{{ policy.version }}</code></p>
        <p v-if="policy.confirmation_age_ms">Возраст подтверждения при последнем контакте {{ policy.confirmation_age_ms }} мс.</p>
      </details>
      <p v-if="policy?.issue" class="error">{{ policy.issue }}</p>
      <div v-for="group in [{ title: 'Желаемые правила', rows: desired, edit: true },
                            { title: 'Подтверждённые правила', rows: policy?.confirmed, edit: false },
                            { title: 'Неактивные DNS-селекторы', rows: policy?.inactive_dns, edit: false, inactive: true }]"
           :key="group.title" class="scroll">
        <div class="panel-title">
          <h3>{{ group.title }} <span class="tag">{{ group.rows?.length ?? 0 }}</span></h3>
        </div>
        <p v-if="group.edit">При равном приоритете первым идёт правило с меньшим ID.
          <template v-if="advanced"> Перетащите строку или используйте стрелки. Приоритеты будут перенумерованы. Адреса одного DNS-селектора должны идти подряд в порядке ID.</template></p>
        <p v-else-if="!group.inactive">Последнее подтверждённое состояние в ядре.</p>
        <p v-if="!group.rows?.length">Нет записей.</p>
        <table v-else class="responsive rules">
          <thead><tr><th>ID</th><th>Приоритет</th><th>Направление</th><th>Источник</th><th>Назначение</th>
            <th>Протокол</th><th>Вердикт</th><th>{{ group.edit ? 'В ядре' : 'Статус' }}</th><th v-if="group.edit || group.inactive">Действия</th></tr></thead>
          <tbody><tr v-for="(row, index) in group.rows" :key="row.rule_id ?? index"
            :draggable="!!(group.edit && advanced && ready)" @dragstart="start(index)" @dragend="dragged=undefined"
            @dragover.prevent @drop.prevent="group.edit && move(dragged,index)">
            <td data-label="ID">{{ row.rule_id ?? '—' }}</td><td data-label="Приоритет">{{ row.priority }}</td><td data-label="Направление">{{ row.direction === 1 ? 'Вход' : 'Выход' }}</td>
            <td data-label="Источник">{{ named(row.source_name) || row.source || 'Любой' }} · {{ row.source_port ?? 'Любой' }}</td>
            <td data-label="Назначение">{{ named(row.destination_name) || row.destination || 'Любой' }} · {{ row.destination_port ?? 'Любой' }}</td>
            <td data-label="Протокол">{{ ['Любой', 'TCP', 'UDP', 'ICMP'][row.protocol] }}</td><td data-label="Вердикт"><span class="tag" :class="row.verdict ? 'good' : 'rejected'">{{ row.verdict ? 'Разрешить' : 'Блокировать' }}</span></td>
            <td :data-label="group.edit ? 'В ядре' : 'Статус'">
              <span v-if="row.enabled === false" class="tag">Отключено</span>
              <small v-if="group.edit">{{ kernelStatus(row) }}</small>
              <small>{{ row.covered_by ? `Перекрыто правилом ${row.covered_by}`
                : row.packets_matched != null ? `Совпадений ${row.packets_matched}` : '' }}</small>
            </td>
            <td v-if="group.inactive" class="operations"><button :disabled="!ready"
                @click="send('policy_remove', { version: policy?.version, inactive: row })">Удалить селектор</button></td>
            <td v-else-if="group.edit" class="operations">
              <template v-if="advanced">
                <button :disabled="!ready || !index" :aria-label="'Поднять правило '+row.rule_id" @click="move(index,index-1)">↑</button>
                <button :disabled="!ready || index===desired.length-1" :aria-label="'Опустить правило '+row.rule_id" @click="move(index,index+1)">↓</button>
                <button :disabled="!ready" @click="toggle(row)">{{ row.enabled === false ? 'Включить' : 'Отключить' }} {{ row.rule_id }}</button>
              </template>
              <button :disabled="!ready" @click="edit(row)">Изменить {{ row.rule_id }}</button>
              <button class="danger" :disabled="!ready"
                      @click="send('policy_remove', { version: policy?.version, rule_id: row.rule_id })">Удалить {{ row.rule_id }}</button>
            </td>
          </tr></tbody>
        </table>
      </div>
    </section>
    <aside class="context-stack">
      <slot name="command" />
      <div class="panel packet-preview">
        <h2>Проверка пакета</h2>
        <details>
        <summary>Проверить пакет</summary>
        <p>Локальный прогноз по последнему снимку ядра для целого IPv4-пакета в одном направлении. Трафик не отправляется.</p>
        <div class="fields">
          <label>Путь<select v-model.number="packet.direction"><option :value="1">Вход</option><option :value="2">Выход</option></select></label>
          <label>Тип пакета<select v-model.number="packet.protocol"><option v-for="(p,i) in protocols.slice(1)" :key="p" :value="i+1">{{ p }}</option></select></label>
          <label>IP отправителя<input v-model.trim="packet.source"></label><label>IP получателя<input v-model.trim="packet.destination"></label>
          <template v-if="packet.protocol!==3">
            <label>Порт отправителя<input v-model.number="packet.source_port" type="number" min="0" max="65535"></label>
            <label>Порт получателя<input v-model.number="packet.destination_port" type="number" min="0" max="65535"></label>
          </template>
        </div>
        <p class="inset" aria-live="polite">{{ decision }}</p>
        </details>
      </div>
    </aside>
  </div>
  <form ref="editor" class="panel editor" @submit.prevent="saveRule">
    <h3>{{ rule.rule_id ? `Изменить правило ${rule.rule_id}` : 'Новое правило' }}</h3>
    <p>Пустые поля адресов и портов допускают любое значение. Приоритет можно оставить пустым.
      <span v-if="advanced">Для подсети используйте CIDR, например 192.0.2.0/24.</span></p>
    <div class="fields rule-fields">
      <label>Направление <select v-model.number="rule.direction"><option :value="1">Вход</option><option :value="2">Выход</option></select></label>
      <label>Протокол <select v-model.number="rule.protocol"><option v-for="(p, index) in ['Любой', 'TCP', 'UDP', 'ICMP']" :key="p" :value="index">{{ p }}</option></select></label>
      <label>Вердикт <select v-model.number="rule.verdict"><option :value="0">Блокировать (Drop)</option><option :value="1">Разрешить (Accept)</option></select></label>
      <label>Приоритет <input v-model.number="rule.priority" type="number" min="1" max="2147483647"
                             :disabled="!!rule.rule_id && !!(named(rule.source_name) || named(rule.destination_name))"></label>
      <label>Источник (IPv4 или DNS) <input v-model="rule.source" maxlength="253"></label>
      <label>Порт источника <input v-model.number="rule.source_port" type="number" min="0" max="65535"></label>
      <label>Назначение (IPv4 или DNS) <input v-model="rule.destination" maxlength="253"></label>
      <label>Порт назначения <input v-model.number="rule.destination_port" type="number" min="0" max="65535"></label>
    </div>
    <div class="actions">
      <div class="inset">Если {{ rule.direction===1 ? 'входящий' : 'исходящий' }} пакет · {{ protocols[rule.protocol] }} ·
        {{ rule.source || '*' }}:{{ rule.source_port ?? '*' }} → {{ rule.destination || '*' }}:{{ rule.destination_port ?? '*' }},
        то <b>{{ rule.verdict ? 'разрешить' : 'блокировать' }}</b>{{ rule.enabled===false ? ' после включения' : '' }}.</div>
      <p v-if="check.error" role="alert" class="error">{{ check.error }}</p>
      <p v-for="message of check.warnings" :key="message" class="notice">{{ message }}</p>
      <button class="primary" :disabled="!ready || !policy?.version || !!check.error">{{ rule.rule_id ? 'Сохранить правило' : 'Создать правило' }}</button>
      <button v-if="rule.rule_id" type="button" @click="resetRule">Отменить редактирование</button>
    </div>
  </form>
  <section id="automatic" tabindex="-1" class="panel">
    <h2>Автоматические правила</h2>
    <p v-if="snapshot?.automatic_rules?.length">Правило действует до 10 минут и удаляется при закрытии сокета владельца.</p>
    <p v-if="!snapshot?.automatic_rules?.length">Нет активных правил.</p>
    <ul v-else class="list"><li v-for="entry in snapshot.automatic_rules" :id="`automatic-rule-${entry.rule_id}`" :key="entry.rule_id" tabindex="-1">
      <div>Правило {{ entry.rule_id }}, совпадений {{ entry.packets_matched }}
        <small v-if="entry.direction">{{ entry.direction === 1 ? 'Вход' : 'Выход' }} · {{ protocols[entry.protocol] }} ·
          {{ entry.source || '*' }}:{{ entry.source_port ?? '*' }} → {{ entry.destination || '*' }}:{{ entry.destination_port ?? '*' }}</small>
      </div>
      <span v-if="entry.estimated_seconds_left != null">Осталось около {{ entry.estimated_seconds_left }} с</span>
      <button :disabled="!ready" @click="send('revoke', { boot_id: boot, rule_id: entry.rule_id })">Отозвать</button>
    </li></ul>
  </section>
</template>
<style scoped>
.policy-workspace { display: grid; gap: var(--gap); align-items: start; min-width: 0 }
.policy-workspace .packet-preview details { border-top: 0; padding-top: 0 }
@media (min-width: 1320px) { .policy-workspace { grid-template-columns: minmax(0, 2.5fr) minmax(16rem, 1fr) } }

@media (min-width: 761px) {
  details .fields { grid-template-columns: repeat(3,minmax(0,1fr)) }
  .rules th, .rules td { padding-inline: 7px }
  .rules td { white-space: normal; overflow-wrap: anywhere }
  .rules td.operations { width: 224px; min-width: 202px }
  .rules .operations button { margin: 3px 4px 3px 0; white-space: nowrap; padding-inline: 7px }
  .rules tr[draggable=true] { cursor: grab }
}
@media (min-width: 761px) and (max-width: 1140px) {
  .rules th { overflow-wrap: anywhere }
  .rules th, .rules td { font-size: .79rem; padding-inline: 4px }
  .rules td.operations { min-width: 135px; width: 140px }
}
</style>
