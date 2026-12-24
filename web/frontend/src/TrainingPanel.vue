<script setup lang="ts">
import { ref, watch } from 'vue'
import type { Snapshot, SendCommand } from './device'
const props = defineProps<{ snapshot?: Snapshot; recording: boolean; ready: boolean; send: SendCommand }>()
const form = ref<Record<string, number | boolean>>({})
const recordingProtocol = ref(1)
const flowLabel = ref(0)
const append = ref(true)

const fields: Record<string, string> = {
  tcp_depth: 'Глубина PST', tcp_threshold: 'Порог PST', tcp_ports: 'Порт реакции PST',
  tcp_rules: 'Автоматические правила PST', flow_window: 'Размер окна SOM', flow_threshold: 'Порог SOM',
  flow_rules: 'Автоматические правила SOM', tcp_feedback: 'Коэффициент коррекции PST',
  som_iterations: 'Итерации SOM', som_radius: 'Радиус SOM', som_rate: 'Скорость обучения SOM',
}
watch(() => props.snapshot?.settings, (settings) => {
  if (settings && !Object.keys(form.value).length) form.value = { ...settings }
}, { immediate: true })

const groups = [
  { title: 'PST', description: 'Анализ последовательностей состояний TCP',
    names: ['tcp_threshold', 'tcp_depth', 'tcp_ports', 'tcp_feedback', 'tcp_rules'] },
  { title: 'SOM', description: 'Анализ окон трафика по карте Кохонена',
    names: ['flow_threshold', 'flow_window', 'som_iterations', 'som_radius', 'som_rate', 'flow_rules'] },
]
</script>

<template>
  <p v-if="!recording && !snapshot?.settings" class="panel">Настройки ещё не получены.</p>
  <form v-if="!recording && snapshot?.settings" @submit.prevent="send('settings', form)">
    <div class="pair">
      <section v-for="group in groups" :key="group.title" class="panel">
        <h2 :class="group.title.toLowerCase()">{{ group.title }}</h2>
        <p>{{ group.description }}</p>
        <div class="fields">
          <label v-for="name in group.names" :key="name" :class="{ inline: typeof form[name] === 'boolean' }">
            {{ fields[name] }}
            <input v-if="typeof form[name] === 'boolean'" v-model="form[name]" type="checkbox">
            <select v-else-if="name === 'tcp_ports'" v-model.number="form[name]">
              <option :value="1">Любой</option><option :value="2">Источник</option><option :value="3">Назначение</option>
            </select>
            <input v-else v-model.number="form[name]" type="number" :step="name === 'som_rate' || name === 'tcp_feedback' ? '0.01' : '1'" required>
          </label>
        </div>
      </section>
    </div>
    <div class="actions">
      <button class="primary" :disabled="!ready">Сохранить настройки</button>
      <button type="button" @click="form = { ...snapshot.settings }">Восстановить наблюдаемые значения</button>
    </div>
  </form>
  <section v-if="recording" class="panel">
    <h2>Запись выборок</h2>
    <p>Выберите профиль или метку и начните запись. Когда данных достаточно, сохраните выборку соответствующего детектора.</p>
    <div class="fields">
      <label>Профиль PST <select v-model.number="recordingProtocol">
        <option v-for="(name, index) in ['HTTP', 'HTTPS', 'FTP', 'SSH', 'Telnet', 'Все', 'Другие']" :key="name" :value="index + 1">{{ name }}</option>
      </select></label>
      <label>Метка SOM <input v-model.number="flowLabel" type="number" min="0"></label>
      <label class="inline"><input v-model="append" type="checkbox"> Дополнить выборку</label>
    </div>
    <p v-if="!append" class="notice">Сохранение заменит существующую выборку.</p>
    <p v-if="snapshot?.training?.tcp_recording">PST записывает последовательности.</p>
    <p v-if="snapshot?.training?.som_recording">SOM записывает окна.</p>
    <p v-if="snapshot?.training?.saving">Сохранение выборки выполняется.</p>
    <div class="actions">
      <button :disabled="!ready || snapshot?.training?.tcp_recording" @click="send('tcp_start', { protocol: recordingProtocol })">Начать PST</button>
      <button :disabled="!ready || !snapshot?.training?.tcp_recording" @click="send('tcp_stop', { append })">Сохранить PST</button>
      <button :disabled="!ready || snapshot?.training?.som_recording" @click="send('som_start', { label: flowLabel })">Начать SOM</button>
      <button :disabled="!ready || !snapshot?.training?.som_recording" @click="send('som_stop', { append })">Сохранить SOM</button>
      <button :disabled="!ready" @click="send('training_cancel')">Отменить запись</button>
    </div>
  </section>
</template>
