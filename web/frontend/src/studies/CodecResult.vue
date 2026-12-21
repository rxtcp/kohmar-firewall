<script setup lang="ts">
import type { CodecReport } from './studies'

defineProps<{ report: CodecReport }>()
const labels: Record<string, string> = {
  encode: 'Запись в новый буфер', encode_reuse: 'Повторное использование буфера',
  decode: 'Полный разбор', loop: 'Контрольный цикл',
  validate: 'Проверка буфера', read_fields: 'Чтение полей',
}
const format = new Intl.NumberFormat('ru-RU', { maximumSignificantDigits: 5 })
function display(value: number | null) { return value == null ? 'Нет данных' : format.format(value) }
</script>

<template>
  <div class="series">
    <p>{{ report.codec }} · Медиана по девяти блокам после прогрева. Время контрольного цикла приведено отдельно и не вычитается.</p>
    <section v-for="language in ['java', 'cpp']" :key="language">
      <h4>{{ language === 'java' ? 'Java' : 'C++' }}</h4>
      <p>От запуска процесса до готовности {{ display(Number(report.process_ready_ns[language])) }} нс</p>
      <p v-if="report.operations.some(row => row.language === language && row.allocated_bytes === null)">
        Счётчик выделений недоступен. Объём выделенной памяти неизвестен.
      </p>
      <div class="series" v-for="item in report.operations.filter(row => row.language === language)" :key="item.operation">
        <strong>{{ labels[item.operation] }}</strong>
        <dl class="facts">
          <div><dt>Первый вызов, нс</dt><dd>{{ display(Number(item.cold_ns)) }}</dd></div>
          <div><dt>После прогрева, нс/объект</dt><dd>{{ display(item.ns_per_object) }}</dd></div>
          <div><dt>Объекты/с</dt><dd>{{ display(item.objects_per_second) }}</dd></div>
          <div><dt>Выделено, байт/объект</dt><dd>{{ display(item.allocated_bytes) }}</dd></div>
          <div v-if="item.operation !== 'loop'"><dt>Размер, байт</dt><dd>{{ item.encoded_bytes }}</dd></div>
          <div v-if="item.operation !== 'loop'"><dt>Размер к JSON</dt><dd>{{ display(item.ratio_json) }} ×</dd></div>
        </dl>
      </div>
    </section>
  </div>
</template>
