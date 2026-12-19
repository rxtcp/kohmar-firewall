<script setup lang="ts">
import { computed } from 'vue'
import { filtering, modeErrors, type Device } from './device'
import { count, localTime } from './format'
import Icon from './Icon.vue'
const props = defineProps<{ device?: Device; online: boolean; error: string }>()
defineEmits<{ navigate: [screen: string]; refresh: [] }>()
const rows = computed(() => {
  const d = props.device
  const s = d?.snapshot
  const f = s?.filter
  const stopped = s?.daemon_running === false
  const managed = d?.capabilities?.includes('lifecycle')
  const seen = (value?: boolean) => props.online ? value : undefined
  const model = (name: 'pst'|'som') => {
    const error = s?.[`${name}_error`]
    const score = s?.score_samples?.slice().reverse().find(sample => sample.detector === name)
    return { name: name.toUpperCase(), page: name === 'pst' ? 'settings' : 'som',
      ok: seen(error || stopped || s?.capture_active === false ? false : score ? true : undefined),
      detail: error || (stopped || !s?.capture_active ? 'Для анализа нужен захват пакетов.' :
        score ? 'Последняя оценка ' + score.score + ' при пороге ' + score.threshold : 'Оценок в последней выборке нет. Проверьте трафик и настройки детектора.') }
  }
  return [
    { name: 'Веб-сервер', ok: props.error ? false : d ? true : undefined, detail: props.error || 'Запрос состояния устройства по HTTPS выполнен.' },
    { name: 'PostgreSQL', ok: props.error || !d ? undefined : true,
      detail: props.error || !d ? 'Не удалось проверить чтение через сервер.' : 'Сервер прочитал состояние устройства из базы.' },
    { name: 'Диспетчер запуска', ok: seen(s?.lifecycle_error ? false : managed ? true : undefined), page: 'overview',
      detail: s?.lifecycle_error ? modeErrors[s.lifecycle_error] || s.lifecycle_error :
        managed ? 'Устройство поддерживает полную остановку и повторный запуск.' : 'Поддержка управления запуском не подтверждена.' },
    { name: 'adsd', ok: seen(s?.daemon_running), page: 'commands',
      detail: stopped ? 'Служба остановлена. Запустите её на странице обзора.' :
        'Последняя связь с устройством · ' + localTime(d?.last_contact) + (s?.command_journal_available === false ? '. Журнал команд недоступен.' : '') },
    { name: 'Netfilter', ok: seen(s?.module_loaded === false ? false : f?.hooks_active), page: 'policy',
      detail: f?.hooks_active ? 'Перехватчики активны. ' + (filtering(s) ? 'Фильтрация включена.' : 'Блокировка выключена.') :
        s?.module_loaded === false ? 'Модуль выгружен.' : 'Проверьте модуль ads_netfilter и связь с ядром.' },
    { name: 'Политика', ok: seen(s?.policy?.issue ? false : f?.policy_ready), page: 'policy',
      detail: s?.policy?.issue || (f?.policy_ready ? 'Правил в подтверждённом снимке · ' + count(s?.policy?.confirmed?.length) : 'Сверьте политику с ядром.') },
    { name: 'Захват пакетов', ok: seen(s?.capture_error ? false : s?.capture_active), page: 'overview',
      detail: s?.capture_error || (s?.capture_active ? 'Потери в ядре · ' + count(s.kernel_losses) + '. Пропуски в кольце · ' +
        count(s.ring_losses) + '. Потери в очередях захвата и оценок · ' + count(s.capture_queue_losses) + ' / ' + count(s.score_queue_losses) : 'Захват не подтверждён.') },
    model('pst'), model('som'),
  ]
})
</script>
<template>
  <section class="panel">
    <div class="panel-title"><h2>Диагностика по последнему снимку</h2>
      <button @click="$emit('refresh')"><Icon name="refresh" />Проверить снова</button></div>
    <p>Откройте строку, чтобы увидеть результат проверки и возможные действия.</p>
    <details v-for="row of rows" :key="row.name">
      <summary :id="row.name === 'Захват пакетов' ? 'capture' : undefined"><b>{{ row.name }}</b>
        <span v-if="online && device?.snapshot?.mode === 'stopped' && ['adsd','Netfilter','Захват пакетов','PST','SOM','Политика'].includes(row.name)" class="tag">Остановлено</span>
        <span v-else class="tag" :class="row.ok == null ? '' : row.ok ? 'applied' : 'pending'">{{ row.ok == null ? 'Нет данных' : row.ok ? 'Работает' : 'Требует внимания' }}</span>
      </summary>
      <p>{{ row.detail }}</p>
      <button v-if="row.page" class="link" @click="$emit('navigate', row.page)">Перейти к разделу <Icon name="arrow" /></button>
    </details>
  </section>
</template>
<style scoped>
details {border-top:1px solid var(--border);padding:14px 0}
summary {cursor:pointer}
summary b {display:inline-block;width:min(48%,20rem)}
</style>
