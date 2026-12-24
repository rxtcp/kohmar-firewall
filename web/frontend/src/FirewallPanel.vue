<script setup lang="ts">
import { computed, ref, useId, watch } from 'vue'
import { commandDetail, firewallMode, modeErrors, modeNames, type Command, type FirewallMode, type Snapshot } from './device'
import Icon from './Icon.vue'

const props = defineProps<{
  snapshot: Snapshot; online: boolean; boot?: string; operator: boolean; supported: boolean
  guarded: boolean; managed: boolean; ready: boolean; switching: boolean; command?: Command
}>()
const emit = defineEmits<{ change: [mode: FirewallMode, options: Record<string, unknown>] }>()
const modes = [
  { id: 'protection', icon: 'shield', text: 'Анализ и блокировка по правилам' },
  { id: 'monitoring', icon: 'pulse', text: 'Анализ и тревоги без блокировок' },
  { id: 'stopped', icon: 'power', text: 'Захват и фильтрация выключены' },
] as const
const current = computed(() => firewallMode(props.snapshot))
const confirmedLabel = computed(() => current.value === 'protection' ? 'Защита активна'
  : current.value ? modeNames[current.value] : 'Режим не подтверждён')
const expanded = ref(false)
const optionsId = useId()
const reason = ref('')
const duration = ref(0)
const trial = ref(true)
const guard = computed(() => props.snapshot.mode_guard)
function submit(mode: FirewallMode) {
  const options: Record<string, unknown> = {}
  if (props.guarded) {
    if (reason.value.trim()) options.reason = reason.value.trim()
    if (mode === 'monitoring' && current.value === 'protection' && duration.value) options.duration_seconds = duration.value
    if (mode === 'protection' && trial.value && current.value) options.trial = true
  }
  emit('change', mode, options)
  reason.value = ''
  duration.value = 0
}
const target = ref<FirewallMode>('monitoring')
const dialog = ref<HTMLDialogElement>()
const recording = computed(() => {
  const training = props.snapshot.training
  return training?.tcp_recording || training?.som_recording || training?.saving
})
const explanation = computed(() => {
  if (!props.online) return 'Последние данные устройства. Связь потеряна.'
  if (props.snapshot.daemon_running === false && props.snapshot.module_loaded)
    return 'Служба остановлена, модуль остался в ядре. Повторите полную остановку.'
  if (!props.supported) return 'Для переключения режимов обновите службу устройства.'
  if (!props.operator) return 'Менять режим может только оператор.'
  if (!props.snapshot.command_journal_available) return 'Журнал команд недоступен. Переключение приостановлено.'
  if (!props.managed) return 'Для полной остановки запустите устройство через диспетчер запуска.'
  if (recording.value) return 'Перед полной остановкой завершите запись или сохранение обучения.'
  if (current.value === 'stopped') return 'Модуль выгружен. Диспетчер на связи и готов запустить службу.'
  if (!current.value) return 'Режим не подтверждён. Проверьте состояние захвата, фильтра и политики.'
  return ''
})
function disabled(mode: FirewallMode) {
  if (!props.ready || mode === current.value) return true
  if (mode === 'stopped') return !props.managed || !!recording.value
  return props.snapshot.daemon_running === false && current.value !== 'stopped'
}
function select(mode: FirewallMode) {
  if (disabled(mode)) return
  if (mode === 'protection' || current.value === 'stopped') submit(mode)
  else {
    target.value = mode
    dialog.value?.showModal()
  }
}
function confirm() {
  dialog.value?.close()
  if (!disabled(target.value)) submit(target.value)
}
watch([() => props.boot, current, () => props.ready], () => dialog.value?.close())
</script>

<template>
  <section class="panel firewall" aria-labelledby="firewall-title">
    <div class="panel-title mode-summary">
      <div class="mode-state" :class="current">
        <Icon name="shield" :size="30" />
        <div>
          <h2 class="visually-hidden" id="firewall-title">Режим Firewall</h2>
          <strong aria-live="polite">{{ confirmedLabel }}</strong>
          <p>{{ !online ? 'Последний известный снимок' :
            snapshot.filter?.policy_ready ? 'Политика подтверждена' : 'Режим по снимку устройства' }}</p>
        </div>
      </div>
      <button :aria-expanded="expanded" :aria-controls="optionsId" @click="expanded = !expanded">
        {{ expanded ? 'Скрыть режимы' : 'Сменить режим' }}
      </button>
    </div>
    <div v-show="expanded" :id="optionsId" class="mode-options">
      <div class="modes">
        <button v-for="mode in modes" :key="mode.id" :class="mode.id" :aria-pressed="current === mode.id"
                :disabled="disabled(mode.id)" @click="select(mode.id)">
          <Icon :name="mode.icon" :size="23" />
          <span>{{ modeNames[mode.id] }}<small>{{ mode.text }}</small></span>
          <Icon v-if="current === mode.id" name="check" :size="17" />
        </button>
      </div>
      <div v-if="guarded && online && operator" class="fields">
        <label v-if="current !== 'protection' && current" class="trial"><input v-model="trial" type="checkbox" :disabled="switching">
          Пробное включение защиты с откатом через 30 с без связи</label>
        <label>Причина переключения<input v-model="reason" :disabled="switching" maxlength="200" placeholder="Необязательно"></label>
      </div>
    </div>
    <p v-if="guard?.phase && guard.restore_mode" class="notice" aria-live="polite">
      <template v-if="guard.phase === 'restored'">Автоматически восстановлен режим «{{ modeNames[guard.restore_mode] }}».</template>
      <template v-else-if="guard.phase === 'restoring'">Восстанавливаем режим «{{ modeNames[guard.restore_mode] }}». Ждём ответа ядра.</template>
      <template v-else-if="guard.phase === 'checking'">Проверяем связь. Без ответа через {{ guard.seconds_left }} с вернётся режим «{{ modeNames[guard.restore_mode] }}».</template>
      <template v-else>Автовозврат в режим «{{ modeNames[guard.restore_mode] }}» через {{ guard.seconds_left }} с.</template>
    </p>
    <p v-else-if="switching" aria-live="polite">Ждём подтверждения режима от устройства…</p>
    <p v-else-if="command?.status === 'pending'" class="notice">Результат переключения пока неизвестен. Идёт сверка состояния.</p>
    <p v-else-if="command?.status === 'rejected' || command?.status === 'expired'" class="bad">
      {{ command.status === 'expired' ? 'Истёк срок команды.' : 'Смена режима отклонена.' }}
      {{ commandDetail(command) }}
    </p>
    <p v-if="snapshot.lifecycle_error && snapshot.lifecycle_error !== command?.result?.reason" class="bad">
      {{ modeErrors[snapshot.lifecycle_error] || snapshot.lifecycle_error }}
    </p>
    <p v-if="explanation">{{ explanation }}</p>
    <dialog ref="dialog" aria-labelledby="confirm-title" aria-describedby="consequences">
      <h2 id="confirm-title">{{ target === 'stopped' ? 'Остановить Firewall полностью?' : 'Отключить блокировку пакетов?' }}</h2>
      <p id="consequences" v-if="target === 'stopped'">
        Служба adsd завершит работу, модуль ядра будет выгружен. Фильтрация, захват и тревоги прекратятся.
        Сохранённые правила останутся на устройстве. Диспетчер позволит запустить Firewall из браузера.
      </p>
      <p id="consequences" v-else>
        Firewall будет пропускать пакеты независимо от правил. Захват, детекторы и тревоги продолжат работать.
      </p>
      <label v-if="guarded && target === 'monitoring' && current === 'protection'">Срок мониторинга
        <select v-model.number="duration"><option :value="0">До ручного включения</option>
          <option :value="300">5 минут</option><option :value="1800">30 минут</option></select>
      </label>
      <div class="actions">
        <button autofocus @click="dialog?.close()">Отмена</button>
        <button class="danger" :disabled="disabled(target)" @click="confirm">
          {{ target === 'stopped' ? 'Остановить полностью' : 'Перейти к мониторингу' }}
        </button>
      </div>
    </dialog>
  </section>
</template>

<style scoped>
.mode-state { display: flex; align-items: center; gap: 13px }
.mode-state svg { color: var(--tone, var(--muted)) }
.mode-state strong { font-size: clamp(1.18rem, 2vw, 1.55rem); color: var(--tone, var(--ink)); line-height: 1.2 }
.mode-options { display: grid; gap: 12px }
.trial { display: flex; align-items: center; gap: 8px; font-size: .86rem }
.modes { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px }
.protection { --tone: #047455; --tint: #eaf9f3; --line: #69c5a6 }
.monitoring { --tone: #8d5406; --tint: #fff7df; --line: #e9b64d }
.stopped { --tone: #b22f38; --tint: #fff0ef; --line: #e69b9b }
.modes [aria-pressed=true] {
  background: var(--tint); color: var(--tone); border-color: var(--line); opacity: 1
}
.modes button { text-align: left; padding: 14px; justify-content: start; gap: 12px; font-size: 1rem }
.modes button[aria-pressed=true] { cursor: default }
.modes span { flex: 1 }
.modes svg { color: var(--tone) }
.modes small { color: var(--muted); font-weight: 400; margin-top: 4px; font-size: .84rem }
@media (max-width: 1030px) {
  .modes { grid-template-columns: 1fr; gap: 8px }
  .modes button { padding: 10px 12px }
}
</style>
