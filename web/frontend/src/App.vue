<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import Experiments from './Experiments.vue'
import DeviceControls from './DeviceControls.vue'
import ComponentStatus from './ComponentStatus.vue'
import TrafficHistory from './TrafficHistory.vue'
import Overview from './Overview.vue'
import Alerts from './Alerts.vue'
import Icon from './Icon.vue'
import { api, errorMessage, loadSession, subscribe, type Session } from './api'
import { linkedAlerts, type Device } from './device'
import { contactAge, localTime } from './format'

const sections = [
  { name: 'Обзор', icon: 'overview', pages: [
    { id: 'overview', name: 'Сводка', title: 'Обзор устройства' },
    { id: 'components', name: 'Компоненты', title: 'Состояние компонентов' },
  ] },
  { name: 'Тревоги', icon: 'alert', pages: [{ id: 'alert', name: 'Тревоги', title: 'Тревоги' }] },
  { name: 'Управление', icon: 'settings', pages: [
    { id: 'policy', name: 'Политика', title: 'Управление Firewall' },
    { id: 'commands', name: 'Журнал команд', title: 'Управление Firewall' },
  ] },
  { name: 'Модели', icon: 'som', pages: [
    { id: 'som', name: 'Карта SOM', title: 'Модели и обучение' },
    { id: 'settings', name: 'Настройки', title: 'Модели и обучение' },
    { id: 'training', name: 'Запись выборок', title: 'Модели и обучение' },
  ] },
  { name: 'Аналитика', icon: 'pulse', pages: [{ id: 'reports', name: 'Аналитика', title: 'Аналитика устройства' }] },
  { name: 'Эксперименты', icon: 'experiments', pages: [{ id: 'experiments', name: 'Эксперименты', title: 'Эксперименты' }] },
]
const session = ref<Session>()
const deviceId = ref('')
const device = ref<Device>()
const error = ref('')
const refreshing = ref(false)
const screen = ref(new URLSearchParams(location.search).has('study') ? 'experiments' : 'overview')
const section = computed(() => sections.find(group => group.pages.some(page => page.id === screen.value))!)
const current = computed(() => section.value.pages.find(page => page.id === screen.value)!)
const menu = ref(false)
const help = ref<HTMLDialogElement>()
const heading = ref<HTMLHeadingElement>()
const controls = ref<InstanceType<typeof DeviceControls>>()
const somCell = ref<{ index: number; version: string }>()

async function connect() {
  error.value = ''
  try {
    session.value = await loadSession()
    deviceId.value = session.value.devices[0] ?? ''
  } catch (reason) {
    error.value = errorMessage(reason)
  }
}

let again = false
let deviceSelection = 0
async function refresh() {
  if (!deviceId.value) return
  if (refreshing.value) {
    again = true
    return
  }
  again = false
  const requested = deviceId.value
  const selection = deviceSelection
  refreshing.value = true
  try {
    const response = await api<Device>('/api/devices/' + encodeURIComponent(requested))
    if (deviceId.value === requested && selection === deviceSelection) {
      device.value = response
      error.value = ''
    }
  } catch (reason) {
    if (deviceId.value === requested && selection === deviceSelection) error.value = errorMessage(reason)
  } finally {
    refreshing.value = false
    if (again || deviceId.value !== requested) void refresh()
  }
}

const streaming = ref(false)
let stream: EventSource | undefined
let fallback: number
function schedule(delay:number) {
  window.clearTimeout(fallback)
  fallback = window.setTimeout(() => {
    void refresh()
    schedule(streaming.value ? 10000 : 2500)
  },delay)
}
watch(deviceId, id => {
  deviceSelection++
  stream?.close()
  somCell.value = undefined
  streaming.value = false
  window.clearTimeout(fallback)
  device.value = undefined
  error.value = ''
  if (!id) return
  void refresh()
  schedule(3000)
  if (typeof EventSource === 'undefined') return
  stream = subscribe(id)
  stream.onmessage = event => {
    if (event.target !== stream) return
    streaming.value = true
    void refresh()
    // Refresh once after the offline deadline even if device events stop.
    schedule(event.data === 'ready' ? 3500 : 10100)
  }
  stream.onerror = event => {
    if (event.target !== stream) return
    streaming.value = false
    schedule(2000)
  }
})
onMounted(connect)
onUnmounted(() => {
  stream?.close()
  window.clearTimeout(fallback)
})

const snapshot = computed(() => device.value?.snapshot)
const now = ref(Date.now())
const age = computed(() => contactAge(device.value?.last_contact, now.value))
watch(() => screen.value !== 'experiments' && !!device.value?.last_contact, (visible, _, onCleanup) => {
  if (!visible) return
  now.value = Date.now()
  const timer = window.setInterval(() => { now.value = Date.now() }, 1000)
  onCleanup(() => window.clearInterval(timer))
})
const online = computed(() => device.value?.online === true && !error.value)
const alerts = computed(() => linkedAlerts(device.value?.events ?? []))
const diagnostics = computed(() => [
  ['Захват', snapshot.value?.capture_error], ['PST', snapshot.value?.pst_error], ['SOM', snapshot.value?.som_error],
].filter(([, message]) => message))

async function navigate(id: string, anchor?: string) {
  menu.value = false
  if (id !== 'som') somCell.value = undefined
  if (id !== 'experiments' && screen.value === 'experiments') {
    const url = new URL(location.href)
    url.searchParams.delete('study')
    history.replaceState(null, '', url)
  }
  screen.value = id
  await nextTick()
  const target = anchor && document.getElementById(anchor)
  if (target) {
    if (target.parentElement instanceof HTMLDetailsElement) target.parentElement.open = true
    target.focus()
  }
  else {
    heading.value?.focus({ preventScroll: true })
    window.scrollTo(0, 0)
  }
}
function openSom(index: number, version: string) {
  somCell.value = { index, version }
  void navigate('som')
}
</script>

<template>
  <a class="skip" href="#main">К содержанию</a>
  <aside class="sidebar" @keydown.esc="menu = false">
    <div class="brand">
      <Icon name="shield" :size="26" />
      <div>Kohmar</div>
      <button class="menu" :aria-expanded="menu" aria-controls="sections" aria-label="Меню" @click="menu = !menu">
        <Icon :name="menu ? 'close' : 'menu'" />
      </button>
    </div>
    <div v-if="session" id="sections" :class="{ expanded: menu }">
      <nav aria-label="Разделы">
        <button v-for="group in sections" :key="group.name" :aria-current="section === group ? 'page' : undefined"
          @click="navigate(group.pages[0].id)">
          <Icon :name="group.icon" /> {{ group.name }}
        </button>
      </nav>
      <button class="guide" @click="help?.showModal()"><Icon name="help" /> Справка</button>
      <div class="identity">
        <span>{{ session.user.slice(0, 1).toUpperCase() }}</span>
        <div>{{ session.user }}<small>{{ session.administrator ? 'Администратор' : session.operator ? 'Оператор' : 'Наблюдатель' }}</small></div>
      </div>
    </div>
  </aside>
  <div class="workspace">
    <header v-if="session" class="topbar">
      <div class="crumb">{{ section.name }}</div>
      <template v-if="screen !== 'experiments' && deviceId">
        <label class="device"><Icon name="device" /> Устройство
          <select v-model="deviceId" :disabled="session.devices.length === 1" :class="{ single:session.devices.length === 1 }">
            <option v-for="id in session.devices" :key="id" :value="id">{{ id }}</option>
          </select>
        </label>
        <span class="connection" :class="{ live: online }" :title="streaming ? 'События от сервера' : 'Резервное обновление'">{{ online ? 'На связи' : device || error ? 'Нет связи' : 'Загрузка…' }}</span>
        <time v-if="age" class="contact" :datetime="device?.last_contact" :title="localTime(device?.last_contact)">
          Контакт {{ age }}
        </time>
        <button class="icon" aria-label="Обновить данные" title="Обновить данные" :disabled="refreshing" @click="refresh"><Icon name="refresh" /></button>
      </template>
      <span v-else-if="screen === 'experiments'" class="muted">Файлы и исследования</span>
    </header>
    <main id="main" tabindex="-1">
      <template v-if="!session">
        <section v-if="error" class="panel empty">
          <Icon name="alert" :size="32" />
          <h1>Не удалось открыть сеанс</h1>
          <p role="alert">{{ error }}</p>
          <button class="primary" @click="connect"><Icon name="refresh" /> Повторить</button>
        </section>
        <p v-else role="status">Загрузка…</p>
      </template>
      <template v-else>
        <div class="page-title">
          <h1 ref="heading" tabindex="-1">{{ current.title }}</h1>
        </div>
        <nav v-if="deviceId && section.pages.length > 1" class="section-tabs" aria-label="Подразделы">
          <button v-for="page in section.pages" :key="page.id" :aria-current="screen === page.id ? 'page' : undefined"
            @click="navigate(page.id)">{{ page.name }}</button>
        </nav>
        <Experiments v-if="screen === 'experiments'" :device-id="deviceId" @open-firewall="id => id === deviceId && navigate('overview')" />
        <section v-else-if="!deviceId" class="panel empty">
          <Icon name="device" :size="34" />
          <h2>Нет доступных устройств.</h2>
          <p>Проверьте доступ к устройствам у администратора. Для анализа файлов подключение не требуется.</p>
          <button class="primary" @click="navigate('experiments')">Перейти к экспериментам <Icon name="arrow" /></button>
        </section>
        <template v-else>
          <div v-if="error" class="error" role="alert">Не удалось обновить данные устройства {{ deviceId }}. {{ error }}</div>
          <p v-if="snapshot && !online" class="notice">Показано последнее состояние, полученное от устройства. Команды недоступны до восстановления связи.</p>
          <p v-for="[source, message] in diagnostics" :key="source" class="error">{{ source }}. {{ message }}</p>
          <DeviceControls :key="deviceId" ref="controls" :user="session.user" :id="deviceId" :online="online"
                          :capabilities="device?.capabilities" :operator="session.operator" :supported="device?.capabilities?.includes('commands') === true"
                          :boot="device?.boot_id" :snapshot="snapshot" :commands="device?.commands"
                          :last-contact="device?.last_contact" :contact-age="age" :screen="screen" :som-cell="somCell"
                          @navigate="navigate" @journal="navigate('commands')" />
          <Overview v-if="screen === 'overview'" :id="deviceId" :online="online" :contact="device?.last_contact" :key="deviceId" :snapshot="snapshot"
                    @navigate="navigate">
            <Alerts :preview="true" :alerts="alerts" :device="device" :can-correct="!!controls?.ready"
              @send="(type, params) => controls?.send(type, params)" @all="navigate('alert')"
              @rule="navigate('policy', 'automatic-rule-' + $event)"
              @som="openSom" @correct="controls?.send('correct', { alert_id: $event.alert_id, boot_id: $event.boot_id })" />
          </Overview>
          <TrafficHistory v-if="screen === 'reports'" :key="deviceId" :id="deviceId" :online="online" :snapshot="snapshot"
            :contact="device?.last_contact" report :administrator="session.administrator" />
          <ComponentStatus v-if="screen === 'components'" :device="device" :online="online" :error="error"
                           @navigate="navigate" @refresh="refresh" />
          <Alerts v-if="screen === 'alert'" :key="deviceId + screen"
                  :preview="false" :alerts="alerts" :device="device" :can-correct="!!controls?.ready"
                  @send="(type,params) => controls?.send(type,params)" @rule="navigate('policy', 'automatic-rule-' + $event)"
                  @som="openSom" @correct="controls?.send('correct', { alert_id: $event.alert_id, boot_id: $event.boot_id })" />
        </template>
      </template>
    </main>
  </div>
  <dialog ref="help" aria-labelledby="help-title">
    <div class="panel-title"><h2 id="help-title">Как работать с Kohmar</h2>
      <button class="icon" aria-label="Закрыть" @click="help?.close()"><Icon name="close" /></button>
    </div>
    <h3>С чего начать</h3>
    <p>Выберите устройство вверху страницы. Сервер сообщает об изменениях автоматически. Если поток событий прервётся, браузер повторит запрос. Время последнего контакта показывает, когда устройство связывалось с сервером.</p>
    <h3>Как читать график</h3>
    <p>PST ищет аномалии в последовательностях состояний TCP. SOM анализирует окна сетевого трафика. У каждого детектора свой порог. На графике показана выборка оценок, полный список полученных тревог доступен в разделе «Тревоги».</p>
    <h3>Что происходит после команды</h3>
    <p>Сервер ставит команду в очередь. Проверьте результат в журнале команд. Статус «Подтверждено» означает, что устройство сообщило об успешном выполнении.</p>
    <h3>Работа без устройства</h3>
    <p>В «Экспериментах» можно проверить файл PCAP, оценить точность по разметке или открыть готовый отчёт.</p>
  </dialog>
</template>
