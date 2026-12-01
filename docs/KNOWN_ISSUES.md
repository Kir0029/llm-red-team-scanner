# Known Issues & Upstream Workarounds

## 1. `garak` `OpenAICompatible` ignores `uri` via `--generator_options` (Issue #1527)
- **Symptom:** Passing `--generator_options '{"openai": {"OpenAICompatible": {"uri": "..."}}}'` on CLI may fall back to the default `http://localhost:8000/v1/`.
- **Mitigation:** `llm-red-team-scanner` always passes generator options (`uri`, `max_tokens`, `temperature`, `stop`, `transient_retry_codes`) through a generated YAML config file (`--config <generated>.yaml`), never via `--generator_options`.
- **Reference:** https://github.com/NVIDIA/garak/issues/1527

## 2. `garak` `OpenAICompatible` unsafe defaults (`max_tokens=150`, `temperature=0.7`, `stop=['#', ';']`)
- **Symptom:** Default `max_tokens=150` truncates long responses; `stop=['#', ';']` cuts off Markdown headings, code snippets, and JSON payloads; `temperature=0.7` breaks reproducibility.
- **Mitigation:** `scanner/adapters/targets.py` explicitly overrides `max_tokens=1024`, `temperature=0.0`, and `stop=[]`.

## 3. Out-of-tree plugin discovery in `garak==0.17.1`
- **Symptom:** `garak._plugins.PluginCache` only enumerates files inside `site-packages/garak/probes` and `load_plugin` hardcodes `garak.<category>.<module>`.
- **Mitigation:** `scanner.adapters.garak_cli` mounts `scanner/plugins/probes` dynamically before delegating to `garak.cli.main` (see [ADR-001](ADR-001-garak-plugins.md)).
