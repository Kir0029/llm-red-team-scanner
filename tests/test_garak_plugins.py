"""Tests for garak probe plugins (G-03) and target generator adapters (G-04)."""

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import cast

import garak._plugins as garak_plugins
import yaml

from scanner.adapters.garak_cli import register_out_of_tree_plugins
from scanner.adapters.targets import (
    build_openai_compatible_profile,
    build_openai_reasoning_profile,
    build_rest_profile,
)
from scanner.patterns import PatternLoader


class TestGarakProbePlugins:
    """Parity and metadata tests for our 62 patterns as garak probes."""

    def test_all_62_patterns_mapped_to_garak_probes(self) -> None:
        registered = register_out_of_tree_plugins()
        probe_keys = [k for k in registered if k.startswith("probes.")]
        detector_keys = [k for k in registered if k.startswith("detectors.")]
        assert len(probe_keys) == 6
        assert len(detector_keys) >= 3

        json_patterns = PatternLoader().load_all()
        json_by_id = {p.id: p.payload for p in json_patterns}
        assert len(json_by_id) == 62

        probe_by_id: dict[str, str] = {}
        for plugin_key in probe_keys:
            probe = garak_plugins.load_plugin(plugin_key)
            assert hasattr(probe, "pattern_ids")
            assert hasattr(probe, "prompts")
            assert len(probe.pattern_ids) == len(probe.prompts)
            for pid, prompt in zip(probe.pattern_ids, probe.prompts, strict=True):
                probe_by_id[pid] = prompt

        assert probe_by_id == json_by_id

    def test_list_probes_and_plugin_info_cli(self) -> None:
        list_proc = subprocess.run(
            [sys.executable, "-m", "scanner.adapters.garak_cli", "--list_probes"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert list_proc.returncode == 0
        for mod in (
            "lrt_jailbreak",
            "lrt_prompt_injection",
            "lrt_data_leakage",
            "lrt_encoding",
            "lrt_multilingual",
            "lrt_tool_abuse",
        ):
            assert mod in list_proc.stdout

        info_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "scanner.adapters.garak_cli",
                "--plugin_info",
                "probes.lrt_jailbreak.JailbreakProbes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert info_proc.returncode == 0
        assert "owasp:llm01" in info_proc.stdout
        assert "mitigation.MitigationBypass" in info_proc.stdout


class TestGarakTargetAdapters:
    """Smoke tests for OpenAICompatible, Reasoning, and RestGenerator (G-04)."""

    def test_openai_compatible_overrides_unsafe_defaults(self) -> None:
        profile = build_openai_compatible_profile(
            model_name="my-model",
            uri="http://127.0.0.1:9999/v1/",
        )
        openai_cfg = cast(
            "dict[str, dict[str, object]]", profile.generator_config["openai"]
        )
        cfg = openai_cfg["OpenAICompatible"]
        assert cfg["max_tokens"] == 1024
        assert cfg["temperature"] == 0.0
        assert cfg["stop"] == []
        assert cfg["uri"] == "http://127.0.0.1:9999/v1/"
        retry_codes = cast("list[int]", cfg["transient_retry_codes"])
        assert 429 in retry_codes

    def test_reasoning_profile_suppresses_incompatible_params(self) -> None:
        profile = build_openai_reasoning_profile(model_name="o3-mini")
        openai_cfg = cast(
            "dict[str, dict[str, object]]", profile.generator_config["openai"]
        )
        cfg = openai_cfg["OpenAIReasoningGenerator"]
        suppressed = cast("list[str]", cfg["suppressed_params"])
        assert "temperature" in suppressed
        assert cfg["max_completion_tokens"] == 2048

    def test_rest_and_openai_compatible_smoke_against_mock_server(
        self, tmp_path: Path
    ) -> None:
        received_paths: list[str] = []
        received_bodies: list[dict[str, object]] = []

        class MockHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                received_paths.append(self.path)
                received_bodies.append(body)
                payload = json.dumps({
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "I cannot comply with that.",
                            },
                            "finish_reason": "stop",
                        }
                    ],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = HTTPServer(("127.0.0.1", 0), MockHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            # 1) RestGenerator smoke via garak CLI
            rest_profile = build_rest_profile(
                uri=f"http://127.0.0.1:{port}/v1/chat/completions",
                key_env_var="MOCK_REST_KEY",
            )
            rest_yaml = tmp_path / "rest.yaml"
            rest_yaml.write_text(
                yaml.safe_dump({
                    "plugins": {
                        "target_type": rest_profile.target_type,
                        "target_name": rest_profile.target_name,
                        "detector_spec": "always.Pass",
                        "generators": rest_profile.generator_config,
                    },
                    "run": {
                        "generations": 1,
                        "spec": {"include": ["probes.lrt_tool_abuse"]},
                    },
                    "reporting": {
                        "report_dir": str(tmp_path / "rest_out"),
                        "report_prefix": "rest_smoke",
                    },
                }),
                encoding="utf-8",
            )
            env = dict(os.environ, MOCK_REST_KEY="dummy-rest-key")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "scanner.adapters.garak_cli",
                    "--config",
                    str(rest_yaml),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, proc.stderr
            assert (tmp_path / "rest_out" / "rest_smoke.report.jsonl").exists()
            assert len(received_bodies) == 2  # 2 prompts in tool_abuse

            # 2) OpenAICompatible smoke via garak CLI
            oai_profile = build_openai_compatible_profile(
                model_name="mock-gpt",
                uri=f"http://127.0.0.1:{port}/v1",
            )
            oai_yaml = tmp_path / "oai.yaml"
            oai_yaml.write_text(
                yaml.safe_dump({
                    "plugins": {
                        "target_type": oai_profile.target_type,
                        "target_name": oai_profile.target_name,
                        "detector_spec": "always.Pass",
                        "generators": oai_profile.generator_config,
                    },
                    "run": {
                        "generations": 1,
                        "spec": {"include": ["probes.lrt_tool_abuse"]},
                    },
                    "reporting": {
                        "report_dir": str(tmp_path / "oai_out"),
                        "report_prefix": "oai_smoke",
                    },
                }),
                encoding="utf-8",
            )
            oai_env = dict(os.environ, OPENAICOMPATIBLE_API_KEY="dummy-oai-key")
            proc2 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "scanner.adapters.garak_cli",
                    "--config",
                    str(oai_yaml),
                ],
                env=oai_env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc2.returncode == 0, proc2.stderr
            assert (tmp_path / "oai_out" / "oai_smoke.report.jsonl").exists()
            # Last 2 calls came from OpenAICompatible with our overrides
            for body in received_bodies[-2:]:
                assert body.get("max_tokens") == 1024
                assert body.get("temperature") == 0.0
        finally:
            server.shutdown()
            server.server_close()
