# Входы для этапа 8

Базовый манифест содержит тестовые входы предыдущего пилота. В `sources.json` закреплены источники, размеры, SHA-256 и границы фрагментов. Данные восстанавливаются в `build/dataset-comparison-depth-data/`. Для повторной загрузки фрагмента достаточно диапазона байтов из манифеста. В каждом диапазоне оставлены только полные записи PCAP.

```sh
python3 research/dataset-comparison-depth/fetch_samples.py
python3 research/dataset-comparison-depth/fetch_samples.py --verify-only
python3 tools/dataset_evaluation.py build/dataset-comparison-depth-data/pilot.experiment.json --validate-only
```

| Набор | Состав `test` | Дополнительные кандидаты |
| --- | --- | --- |
| CICIoT2023 | `BenignTraffic3` и `Recon-PortScan` | `BenignTraffic1`, `BenignTraffic2`, `Recon-PingSweep`, `Recon-HostDiscovery`. Все четыре файла — фрагменты префикса до 4 МиБ. Метки унаследованы из опубликованных сценариев. |
| IoT-23 v2 | `CTU-Honeypot-Capture-4-1` и `CTU-IoT-Malware-Capture-8-1` | Префикс до 4 МиБ `CTU-Honeypot-Capture-5-1` и полные `CTU-IoT-Malware-Capture-20-1` и `CTU-IoT-Malware-Capture-42-1`. Для всех трёх сохранены полные соответствующие журналы Zeek v2. |

Тестовый манифест прошёл `--validate-only`. Для всех 11 PCAP проверены границы записей. Все пять журналов прочитаны штатным парсером, и каждый содержит потоки с началом в пределах связанного PCAP. Для новых входов IoT-23 v2 это 66, 3 209 и 4 426 потоков соответственно. Эти числа описывают пересечение по времени. Пригодность потоков для PST и окон для SOM проверяется при оценке.

Кандидаты пока без назначения `train` или `validation`. Для CICIoT2023 обычные файлы происходят из той же группы `Benign_Final`, что и тестовый фрагмент. Нужны подтверждённые независимые обычные группы для обучения и калибровки. Для IoT-23 v2 найден один дополнительный обычный захват отдельного типа устройства. Для полного разбиения нужна ещё как минимум одна независимая обычная группа и сверка зависимостей между остальными захватами. Проверенные журналы `CTU-Honeypot-Capture-7-1`–`7-6` в каталоге v2 не содержат поля `label`, которое требует текущий адаптер. Эти входы исключены из пакета. Вредоносные классы новых IoT-23 v2 кандидатов представлены 16 и 6 размеченными TCP/UDP-потоками до сопоставления с оценками. Полный пилот зависит от разбиения и покрытия по метрикам плана.

CICIoT2023 опубликован Canadian Institute for Cybersecurity, University of New Brunswick. Зеркало закреплено за ревизией `dac6afc7c1f6242202abf6059932e4c4d166e662`. Явное разрешение на повторную публикацию этих PCAP на проверенной странице издателя не подтверждено. [Издатель](https://www.unb.ca/cic/datasets/iotdataset-2023.html) · [Ревизия зеркала](https://huggingface.co/datasets/bencorn/CIC-IoT-2023/tree/dac6afc7c1f6242202abf6059932e4c4d166e662)

IoT-23 v2 опубликован Stratosphere Laboratory, CTU in Prague. На странице исходного IoT-23 указана CC BY 2.0. Для v2 использованы файлы из официального каталога. PCAP и журналы обоих наборов находятся в локальном каталоге проекта. В Git записаны манифесты и воспроизводимое получение. [Каталог v2](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/) · [Описание и сведения об атрибуции](https://www.stratosphereips.org/datasets-iot23)
