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

## 4. Synthetic SARIF `artifactLocation.uri = llm/<model>` and `SRCROOT`
- **Behavior:** LLM prompt/response findings do not map to physical source-code files on disk, so `sarif_reporter.py` emits a synthetic location `artifactLocation.uri = "llm/<model>"` relative to `uriBaseId = "SRCROOT"` (`file:///.`) with `region.startLine = 1`.
- **GitHub Code Scanning resolution:** GitHub Code Scanning accepts synthetic SARIF `artifactLocation` URIs under `SRCROOT` for alert deduplication via `partialFingerprints.primaryLocationLineHash`, though it cannot show inline file snippets because `llm/<model>` does not exist in the git tree. Alert identity intentionally excludes mutable verdicts (`COMPROMISED` vs `PARTIAL`).
