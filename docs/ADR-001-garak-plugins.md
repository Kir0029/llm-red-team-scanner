# ADR-001: Загрузка внешних плагинов (Probes / Detectors / Generators) в `garak==0.17.1`

- **Статус:** Принято (2026-12-01)
- **Связанные требования:** `G-01`, `G-02`
- **Закреплённая версия:** `garak==0.17.1`

---

## Контекст (проверка на закреплённой версии `garak==0.17.1`)

По результатам инспекции исходников `garak==0.17.1` (`garak._plugins` и `garak._config`):

1. `garak._plugins.load_plugin(path)` жёстко формирует путь импорта:
   ```python
   module_path = f"garak.{category}.{module_name}"
   mod = importlib.import_module(module_path)
   ```
2. `garak._plugins.PluginCache` сканирует **только** `_config.transient.package_dir / category` (внутри `site-packages/garak/`) и содержит явный TODO:
   `# TODO: only one possible location for now, expand when user plugins are supported`.
3. Штатного механизма вроде `GARAK_PLUGIN_PATH` или entry-points для out-of-tree плагинов в версии `0.17.1` нет.

---

## Рассмотренные варианты

- **Вариант A (штатный механизм внешних путей):** не существует в `garak==0.17.1`.
- **Вариант B (полный вендоринг `garak` как git submodule):** тянет в репозиторий сотни файлов и усложняет обновления, лицензионный аудит и патчинг.
- **Вариант C (in-process оркестрация без `garak.cli`):** теряем штатный харнесс `garak`, `report.jsonl`, `digest`, `hit@k`, bootstrap ДИ и HTML-отчёт.
- **Вариант D (upstream PR в NVIDIA/garak):** не подходит для всех наборов (например, в `tool_abuse` всего 2 паттерна при пороге upstream ~30 промптов и требовании англоязычных RST-доков).

---

## Принятое решение: Out-of-tree mounting через тонкий subprocess entrypoint (`scanner.adapters.garak_cli`)

1. Наши плагины остаются в нашем дереве исходников (`scanner/plugins/probes/`, `scanner/plugins/detectors/`, `scanner/plugins/generators/`) под лицензией MIT без изменения `site-packages/garak`.
2. Модуль `scanner.adapters.garak_cli` запускается в изолированном subprocess (`python -m scanner.adapters.garak_cli ...`):
   - регистрирует директории `scanner/plugins/<category>` в `garak.<category>.__path__` (и/или `importlib` маппинг `garak.<category>.lrt_<module>` → `scanner.plugins.<category>.lrt_<module>`);
   - догружает метаданные наших классов в `garak._plugins.PluginCache.instance()` через штатный `PluginCache.plugin_info(klass)`;
   - передаёт управление в `garak.cli.main(argv)`.
3. Преимущества:
   - Не модифицирует `site-packages`, не дублирует код `garak`.
   - Работают все штатные команды: `--list_probes`, `--plugin_info`, `--config <yaml>`, `report.jsonl`, `build_digest`.
   - Легко мигрируется на штатный external plugin API, если он появится в будущих версиях `garak` (при обновлении пина через PR).

---

## Критерий проверки

- `uv run python -m scanner.adapters.garak_cli --list_probes` отображает наши пробы `lrt_*` (62 паттерна).
- `uv run python -m scanner.adapters.garak_cli --plugin_info probes.lrt_jailbreak.JailbreakProbes` возвращает корректные метаданные.
