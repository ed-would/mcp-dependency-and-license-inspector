![Из папки с манифестами тянутся линии зависимостей. Под лупой виден пакет с лицензионной биркой и красной печатью.](assets/readme/hero.jpg)

# Dependency & License Inspector MCP

**Какие зависимости мешают выпуску и почему?** MCP-сервер читает манифесты **npm, Python и Maven** в одном проекте, сверяет лицензии и уязвимости с правилами команды и возвращает список нарушений по пакетам.

Из редактора с поддержкой MCP можно запросить отчёт для AppSec, собрать список лицензий для юриста или выгрузить состав проекта (SBOM) в **SPDX 2.3** или **CycloneDX 1.5**. Ядро работает без LLM.

[Демо на семи пакетах](#быстрый-старт) · [Проверка своего проекта](#свой-проект) · [Проверка в CI](#проверка-в-ci)

## <sup><img src="assets/readme/icons/list-tree.svg" width="24" height="24" align="middle" alt=""></sup> Содержание

---

- <img src="assets/readme/icons/rocket.svg" alt="" width="16" height="16" align="absmiddle"> [Быстрый старт](#быстрый-старт)
- <img src="assets/readme/icons/package-search.svg" alt="" width="16" height="16" align="absmiddle"> [Инструменты MCP](#инструменты-mcp)
- <img src="assets/readme/icons/scale.svg" alt="" width="16" height="16" align="absmiddle"> [Правила и статусы](#правила-и-статусы)
- <img src="assets/readme/icons/files.svg" alt="" width="16" height="16" align="absmiddle"> [Отчёты и промпты](#отчёты-и-промпты)
- <img src="assets/readme/icons/folder-open.svg" alt="" width="16" height="16" align="absmiddle"> [Свой проект](#свой-проект)
- <img src="assets/readme/icons/sliders-horizontal.svg" alt="" width="16" height="16" align="absmiddle"> [Настройки](#настройки)
- <img src="assets/readme/icons/flask-conical.svg" alt="" width="16" height="16" align="absmiddle"> [Тесты](#тесты)
- <img src="assets/readme/icons/book-open.svg" alt="" width="16" height="16" align="absmiddle"> [Документация](#документация)
- <img src="assets/readme/icons/file-badge.svg" alt="" width="16" height="16" align="absmiddle"> [Лицензия](#лицензия)

## <sup><img src="assets/readme/icons/rocket.svg" width="24" height="24" align="middle" alt=""></sup> Быстрый старт

В [демопроекте](demo_project/) две зависимости npm и пять пакетов Python. Строгая политика требует определить лицензию каждого из них. Чтобы увидеть, что произойдёт при нехватке данных, понадобятся Docker и MCP-клиент. Для MCP Inspector установите [Node.js](https://nodejs.org/) с `npx`.

**1. Соберите образ** из корня репозитория. Манифесты уже входят в образ. Устанавливать зависимости из `demo_project` не нужно.

```bash
docker build \
  -t dependency-inspector-mcp .
```

**2. При желании проверьте готовность.** Команда запустит сервер, проверит `/health` и завершится с кодом 0 при ответе `200` и статусе `ok`.

```bash
docker run --rm \
  dependency-inspector-mcp smoke
```

**3. Запустите сервер** и оставьте терминал открытым. Чтобы остановить контейнер, нажмите Ctrl+C.

```bash
docker run --rm \
  -p 127.0.0.1:8000:8000 \
  --memory=2048m --cpus=2 \
  -e DEMO_MODE=true \
  dependency-inspector-mcp serve
```

**4. Подключите MCP Inspector.** Во втором терминале выполните команду ниже. В Inspector выберите **Streamable HTTP**, укажите `http://localhost:8000/mcp` и нажмите **Connect**.

```bash
npx -y @modelcontextprotocol/inspector
```

Если браузер показывает `406` при открытии `/mcp`, проверьте сервер по адресу `http://localhost:8000/health`. Путь `/mcp` предназначен для запросов MCP-клиента.

**5. Вызовите `check_policy_compliance`** с такими аргументами. В отдельном поле `policy_path` в Inspector вводите путь без кавычек.

```json
{
  "project_path": "demo_project",
  "policy_path":
    "demo_project/policy_strict.yaml"
}
```

Сравните пять полей ответа с ожидаемым результатом для этого демопроекта.

```json
{
  "compliant": false,
  "packages_checked": 7,
  "violations_count": 7,
  "demo_mode": true,
  "vulnerability_scan_status": "demo"
}
```

[На снимке из Inspector](presentation/tools/check_policy_compliance%20success.png) видно, как успешный вызов вернул семь нарушений. Откройте `violations` и найдите `lodash` версии `4.17.15`. В [манифесте](demo_project/package.json) лицензия MIT относится к самому проекту. Для `lodash` и остальных шести зависимостей лицензия в доступных метаданных не указана. В [политике](demo_project/policy_strict.yaml) включён `deny_unknown_license`, поэтому каждая такая запись даёт нарушение `unknown_license`.

![В демо сервер читает пакеты, лицензии и правила из файлов. Уязвимости и замены берёт из примеров.](assets/readme/demo.jpg)

В режиме `DEMO_MODE=true` сервер читает файлы проекта и политики, а уязвимости берёт из примеров без запросов к OSV. Если ни одна пара «имя и версия» не совпала, он покажет все демонстрационные записи. Варианты замены остаются примерами и при выключенном деморежиме.

[Продолжить демо и запросить замены для lodash и requests](DEMO.md)

## <sup><img src="assets/readme/icons/package-search.svg" width="24" height="24" align="middle" alt=""></sup> Инструменты MCP

Сервер публикует шесть инструментов с описаниями и схемами аргументов. Клиент отправляет запросы по JSON-RPC 2.0 и получает структурированный результат. Первые четыре инструмента также возвращают сводку в Markdown в поле `summary`.

**Состав проекта** · `analyze_project_dependencies`

Передайте `project_path`. В `packages` у каждой записи есть имя, версия, экосистема и признак прямой зависимости `direct`. Счётчики `total_packages`, `direct_count`, `transitive_count` и `ecosystem_counts` помогают проверить охват.

Для короткой сводки передайте `{"project_path":"demo_project","limit":2}`. Сервер покажет два пакета в JSON и Markdown, укажет `truncated_count: 5` и сохранит итог по всем семи. Без `limit` список полный. Ограничение не влияет на проверку политики и SBOM.

| Экосистема | Какие файлы читает сервер |
| --- | --- |
| npm | `package.json`, `package-lock.json` (v2/v3), `pnpm-lock.yaml` |
| Python / PyPI | `requirements.txt`, `pyproject.toml`, `poetry.lock` |
| Maven | `pom.xml` версии модели 4.0.0, только прямые зависимости JAR |

Сервер обходит вложенные папки и объединяет записи, если совпадают имя, версия и экосистема. Он не устанавливает пакеты. Например, из `flask>=2.3.0` парсер извлечёт `2.3.0`. Установленная версия может отличаться. Полнота транзитивных связей зависит от данных в файлах и возможностей парсера. Файлы Yarn, Gradle, Go и Cargo сервер пропускает.

Для Maven подходят самостоятельные проекты с явными версиями, простыми локальными свойствами или локальным `dependencyManagement`. Родительский POM, модули, профили Maven, импорт BOM и неразрешённые версии останавливают проверку. [Границы поддержки Maven](docs/FAQ.md#что-именно-проверяется-в-maven) описаны в FAQ.

**Уязвимости** · `scan_vulnerabilities`

По `project_path` сервер собирает пакеты и возвращает `packages_scanned`, `counts_by_severity`, `vulnerabilities`, `demo_mode` и `vulnerability_scan_status`. В обычном режиме он отправляет в [OSV](https://google.github.io/osv.dev/post-v1-querybatch/) имена, версии и экосистемы. Ответ может содержать только идентификатор уязвимости. Тогда серьёзность остаётся `unknown`, а исправленная версия может отсутствовать.

**Лицензии** · `scan_licenses`

Укажите `project_path`, чтобы сопоставить пакеты с локальными метаданными по имени и экосистеме. В ответе есть `total_packages` и массив `licenses` с полями `package`, `version`, `ecosystem`, `license`, `spdx_id`, `category` и признаками `is_copyleft`, `is_unknown`, `is_multiple`.

Вместо пути можно передать `packages`, например `[{"name":"requests"}]`. Поля `version` и `ecosystem` необязательны. Без манифестов у сервера нет данных о лицензии, поэтому результатом будет `Unknown`. Сверьте такие записи с исходными материалами пакета.

**Проверка правил** · `check_policy_compliance`

Для `project_path` инструмент сам собирает пакеты, проверяет лицензии и уязвимости и применяет [политику](#правила-и-статусы). Предварительно вызывать другие инструменты не нужно. У каждого нарушения в `violations` есть тип, экосистема, пакет, версия, пояснение и рекомендация. Для уязвимости указан также `vulnerability_id` из OSV.

**Состав поставки** · `generate_sbom`

Передайте `project_path` и выберите `format`. Значение `spdx` по умолчанию даёт SPDX 2.3, а `cyclonedx` даёт CycloneDX 1.5. Ответ содержит `format`, `package_count` и `sbom`. Для передачи в другую систему сохраните сам объект `sbom` как JSON.

**Примеры замен** · `suggest_dependency_replacements`

Передайте массив `packages`. Для каждого пакета укажите `name` и причину `reason` (`cve` или `license`). Можно добавить `version` и `ecosystem`.

```json
{
  "packages": [
    {
      "name": "lodash",
      "version": "4.17.15",
      "ecosystem": "npm",
      "reason": "cve"
    }
  ]
}
```

В `results[].alternatives` для этого примера будут `lodash-es` и `remeda`. Сейчас инструмент всегда возвращает `demo_mode: true`. Параметр `policy` принимается, но не фильтрует варианты. Перед заменой проверьте совместимость, версию, лицензию и уязвимости кандидата.

## <sup><img src="assets/readme/icons/scale.svg" width="24" height="24" align="middle" alt=""></sup> Правила и статусы

Для своих правил передайте путь к файлу YAML или JSON в `policy_path`. Можно также передать объект или путь в `policy`. Непустой `policy_path` имеет приоритет. Если файл не удаётся прочитать или разобрать, проверка останавливается с ошибкой.

Если вы не передали политику, действуют [правила по умолчанию](src/mcp_dependency_inspector/models/policy.py). Чтобы сравнить их со строгой политикой из демо, вызовите `check_policy_compliance` ещё раз с одним аргументом `{"project_path":"demo_project"}`. При тех же файлах и `DEMO_MODE=true` вы получите `compliant: true`. Неизвестные лицензии по умолчанию разрешены, а обе демонстрационные уязвимости ниже критического уровня.

<details>
<summary>Пять базовых правил и их значения по умолчанию</summary>

```yaml
allowed_licenses: []
denied_licenses: []
deny_unknown_license: false
block_critical_cve: true
block_high_cve: false
```

Явный запрет в `denied_licenses` имеет приоритет. Если заполнен `allowed_licenses`, распознанная лицензия должна входить в этот список. Для неизвестных лицензий есть отдельное правило `deny_unknown_license`. Уровни `critical` и `high` блокируются независимо.

</details>

**Разные правила в одном проекте.** В [примере с профилем](demo_project/policy_mixed.yaml) проверка неизвестных лицензий обязательна для Python и отключена для npm. Вызовите `check_policy_compliance` с `policy_path="demo_project/policy_mixed.yaml"` и тем же `project_path="demo_project"`. В деморежиме вы получите пять нарушений на семь пакетов.

В `ecosystem_binding` свяжите `npm`, `pypi` или `maven` с именем из `profiles`. Профиль переопределяет только перечисленные в нём правила. Остальные экосистемы используют общие правила. Проверьте существующие файлы политик перед запуском — неизвестные поля, повторные ключи и неверные привязки теперь вызывают ошибку.

**Почему при нуле нарушений бывает `compliant: false`?** Проверка проходит, только если сервер смог оценить все включённые правила и не нашёл нарушений. Начните с поля `vulnerability_scan_status`.

```mermaid
flowchart TB
    accTitle: Как сервер определяет соответствие политике
    accDescr: Для положительного результата нужны достаточные данные и отсутствие нарушений.
    ready{"Данных хватает?"}
    ready -->|Нет| fail["compliant = false"]
    ready -->|Да| rules{"Есть нарушения?"}
    rules -->|Да| fail
    rules -->|Нет| pass["compliant = true"]
    classDef question fill:#0D2538,stroke:#1680AF,color:#F8FAFC
    classDef accepted fill:#E4FAF3,stroke:#0E8778,color:#0D2538
    classDef rejected fill:#FFF0EA,stroke:#C65B43,color:#5C251F
    class ready,rules question
    class pass accepted
    class fail rejected
```

- `ok` означает, что сканирование завершилось. Проверьте сами находки и поле `compliant`.
- `demo` указывает на встроенные примеры уязвимостей. Для проверки перед выпуском переключитесь на OSV.
- `unavailable` означает сбой или неполный ответ OSV. В `scan_vulnerabilities` при этом `packages_scanned` равен `0`, а список пуст. Повторите проверку.
- `incomplete` появляется при проверке политики, если у находки неизвестна серьёзность, а хотя бы одно правило блокировки по уровню включено. Найдите запись по идентификатору и уточните уровень риска.

При `unavailable` и `incomplete` сервер возвращает `compliant: false` и сохраняет в отчёте уже выявленные нарушения.

## <sup><img src="assets/readme/icons/files.svg" width="24" height="24" align="middle" alt=""></sup> Отчёты и промпты

Откройте **Resources** в MCP-клиенте, чтобы прочитать последний результат в JSON. До первого вызова соответствующее поле `report` или `sbom` равно `null`.

- В `report://latest` хранятся путь к проекту и отчёт `check_policy_compliance`.
- После `generate_sbom` откройте `sbom://latest/spdx` или `sbom://latest/cyclonedx` в зависимости от выбранного формата.

**Результаты общие для всех клиентов одного процесса.** При следующей проверке отчёт заменяется. SBOM обновляется отдельно для каждого формата. После перезапуска данные исчезают. Для сравнения двух политик сохраните первый ответ до второго вызова.

В **Prompts** выберите шаблон и передайте `project_path`. Сервер вернёт инструкцию на английском языке. Инструменты вызывает клиент.

- `audit_dependencies_and_risks` предлагает собрать зависимости, проверить уязвимости, лицензии и политику по умолчанию, затем расставить приоритеты и запросить варианты замен.
- `license_report_for_legal` предлагает сгруппировать результаты `scan_licenses` и `check_policy_compliance` по типу лицензии и отметить пакеты для ручной проверки.

## <sup><img src="assets/readme/icons/folder-open.svg" width="24" height="24" align="middle" alt=""></sup> Свой проект

Все пути должны быть доступны **процессу сервера**. Для относительных путей точкой отсчёта служит рабочая папка сервера. В обычном режиме (`DEMO_MODE=false`) для запросов к OSV нужен доступ к сети. Ключ API не требуется.

**Docker и Streamable HTTP**

Остановите контейнер с демо. Из корня проверяемого проекта запустите собранный ранее образ. Пример для Bash и Zsh открывает порт только на локальном компьютере.

```bash
docker run --rm \
  -p 127.0.0.1:8000:8000 \
  --memory=2048m --cpus=2 \
  -v "$PWD:/workspace:ro" \
  -e ALLOWED_BASE_PATH=/workspace \
  -e DEMO_MODE=false \
  dependency-inspector-mcp serve
```

![Docker открывает текущую папку $PWD внутри контейнера по пути /workspace только для чтения.](assets/readme/mount.jpg)

Подключитесь к `http://localhost:8000/mcp` и передайте `{"project_path":"/workspace"}` в `analyze_project_dependencies`. Сравните `ecosystem_counts` с составом проекта. Для проверки по своей политике поместите файл в эту же папку и укажите путь внутри контейнера, например `/workspace/policy.yaml`.

**Локальный процесс и stdio**

Для установки нужен Python 3.11 или новее. Выполните команды из корня этого репозитория в Bash или Zsh.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

В MCP-клиенте укажите полный путь к `.venv/bin/dependency-inspector-mcp` как команду запуска. Клиент сам запустит процесс и будет общаться с ним через стандартные потоки. Для `project_path` удобнее использовать абсолютный путь.

[Пример mcp.json](mcp.json) запускает тот же сервер через `.venv/bin/python -m mcp_dependency_inspector.server` из корня репозитория. В примере включён деморежим. Для запросов к OSV задайте в `env` значение `"DEMO_MODE": "false"`.

### Проверка в CI

В окружении Python из предыдущего шага можно проверить проект без запуска MCP-сервера. Команда обращается к OSV и выводит отчёт `check_policy_compliance` в JSON. Сохраняйте его в каталоге текущей сборки.

```bash
DEMO_MODE=false python -m mcp_dependency_inspector.entrypoint \
  ci-check demo_project demo_project/policy_strict.yaml > report.json
```

Путь к политике необязателен. Код `0` означает, что нарушений нет, `1` — найдены нарушения, `2` — нет пригодного для выпуска результата. Последний случай включает деморежим, отсутствие зависимостей и неполную проверку. Для строгой политики из примера неизвестные лицензии считаются нарушениями.

Чтобы увидеть изменения между двумя завершёнными проверками с одной политикой, сохраните их отчёты и выполните команду локально.

```bash
python -m mcp_dependency_inspector.entrypoint compare-reports before.json after.json
```

В ответе будут появившиеся и исчезнувшие записи, а также число совпадений. [Как читать сравнение](DEMO.md#сравнение-двух-запусков). Код выхода этой команды показывает, удалось ли сравнение. Для решения о выпуске используйте результат `ci-check`.

## <sup><img src="assets/readme/icons/sliders-horizontal.svg" width="24" height="24" align="middle" alt=""></sup> Настройки

Сервер читает `.env` из рабочей папки процесса. При запуске из корня репозитория скопируйте [пример](.env.example) командой `cp .env.example .env`, если у вас ещё нет своего `.env`. В Docker передайте переменные через `-e` или `--env-file`. По умолчанию `DEMO_MODE=false`, а `OSV_API_BASE` указывает на `https://api.osv.dev`.

Инструменты, которые читают проект, принимают `exclude_dirs`. Непустой список **заменяет** [стандартные исключения](src/mcp_dependency_inspector/config.py), в том числе `node_modules`, `.venv` и `.git`. Ошибка чтения или разбора найденного манифеста останавливает сканирование.

<details>
<summary>Доступ к файлам, лимиты и таймауты</summary>

- `ALLOWED_BASE_PATH` по умолчанию не задан. Если указать папку, реальные пути к проекту, файлу политики и найденным манифестам должны оставаться внутри неё.
- `MAX_INPUT_PATH_LENGTH` задаёт максимальную длину пути к проекту или политике. По умолчанию это 4096 символов.
- `MAX_EXCLUDE_DIRS` допускает до 100 имён папок в `exclude_dirs`.
- `MAX_POLICY_PAYLOAD_BYTES` ограничивает размер политики в виде объекта JSON до 524288 байт (512 КиБ).
- `MAX_MANIFEST_FILE_BYTES` по умолчанию равен 5242880 байт (5 МиБ). Если хотя бы один манифест или lock-файл превышает лимит, сканирование останавливается.
- `TOOL_TIMEOUT_SECONDS` задаёт время ожидания ответа. По умолчанию это 120 секунд. Значение `0` отключает таймаут.

При включённом таймауте сервер выполняет до четырёх вызовов одновременно. После истечения срока работа может продолжаться в фоне и занимать слот до завершения. Такой результат не попадёт в `report://latest` или ресурсы SBOM. Если все слоты заняты, повторите запрос позже.

</details>

## <sup><img src="assets/readme/icons/flask-conical.svg" width="24" height="24" align="middle" alt=""></sup> Тесты

В активном окружении Python 3.11+ из корня репозитория выполните следующие команды. Тесты используют локальные примеры и имитируют ответы OSV.

```bash
python -m pip install \
  -r requirements-dev.txt
export DEMO_MODE=true
python -m pytest tests/ -v --tb=short
```

Если пакет не установлен, [тесты](tests/conftest.py) сами добавят `src` в путь импорта. Для ручного запуска без установки пакета нужны зависимости из [requirements.txt](requirements.txt) и `export PYTHONPATH=src:$PYTHONPATH`.

## <sup><img src="assets/readme/icons/book-open.svg" width="24" height="24" align="middle" alt=""></sup> Документация

- [Демо](DEMO.md) и [частые вопросы](docs/FAQ.md) помогут проверить подключение и разобраться с ошибками.
- [Архитектура и API](plan/05-architecture-and-api.md), [план реализации](plan/06-implementation-plan.md) и [следующие шаги](plan/07-next-steps.md) собраны в [плане проекта](plan/). Текущие сигнатуры инструментов можно сверить с [кодом сервера](src/mcp_dependency_inspector/server.py).

## <sup><img src="assets/readme/icons/file-badge.svg" width="24" height="24" align="middle" alt=""></sup> Лицензия

Лицензия на код проекта в репозитории не указана. Условия использования [иконок Lucide](assets/readme/icons/LICENSE) относятся к иллюстрациям в заголовках и оглавлении.
