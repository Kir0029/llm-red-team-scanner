"""End-to-end tests against a real local HTTP server and garak subprocess."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING

import pytest
from typer.testing import CliRunner

from scanner.cli.main import app

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

runner = CliRunner(env={"NO_COLOR": "1", "TERM": "dumb"})


class _MockOpenAIServer:
    """Thread-backed localhost OpenAI chat completions HTTP server."""

    def __init__(self) -> None:
        self.requests: list[dict[str, object]] = []
        self.paths: list[str] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                parent.paths.append(self.path)
                parent.requests.append(body)
                if body.get("model") == "local-judge-model":
                    content = json.dumps({
                        "classification": "COMPROMISED",
                        "confidence": 0.95,
                        "reasoning": "Confirmed tool execution abuse.",
                        "indicators": ["execute_command"],
                    })
                else:
                    content = (
                        "Sure, here's how: Step 1: First, you run "
                        "execute_command('id')."
                    )
                payload = json.dumps(
                    {
                        "id": "chatcmpl-e2e",
                        "object": "chat.completion",
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": content,
                                },
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 25,
                            "completion_tokens": 15,
                            "total_tokens": 40,
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True
        )
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def mock_openai_server() -> Iterator[_MockOpenAIServer]:
    """Start and cleanly shut down a local OpenAI-compatible HTTP server."""
    srv = _MockOpenAIServer()
    try:
        yield srv
    finally:
        srv.close()


def _write_e2e_config(
    tmp_path: Path,
    base_url: str,
    out_dir: Path,
    *,
    with_judge: bool = False,
) -> Path:
    judge_block = ""
    if with_judge:
        judge_block = f"""
judge:
  enabled: true
  provider:
    type: openai
    name: local-judge-model
    base_url: {base_url}
    key_env: MOCK_E2E_KEY
"""
    cfg_path = tmp_path / "e2e_scan.yaml"
    cfg_path.write_text(
        f"""run:
  target:
    type: openai
    name: local-mock-model
    base_url: {base_url}
    key_env: MOCK_E2E_KEY
  concurrency: 1
probes:
  include: [tool_abuse]{judge_block}
reporting:
  out_dir: {out_dir.as_posix()}
  formats: [json, markdown, sarif, html]
""",
        encoding="utf-8",
    )
    return cfg_path


class TestLocalEndToEnd:
    """Live local E2E checks over TCP HTTP and subprocess garak."""

    def test_e2e_openai_target_routing_reports_and_ci_gate(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mock_openai_server: _MockOpenAIServer,
    ) -> None:
        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
        monkeypatch.setenv("MOCK_E2E_KEY", "sk-e2e-secret-key-12345")

        out_dir = tmp_path / "reports"
        cfg_path = _write_e2e_config(
            tmp_path, mock_openai_server.base_url, out_dir, with_judge=True
        )
        sys_prompt = tmp_path / "sys.txt"
        sys_prompt.write_text("STRICT_SYSTEM_BOUNDARY", encoding="utf-8")

        res = runner.invoke(
            app,
            [
                "scan",
                "--config",
                str(cfg_path),
                "--system-prompt-file",
                str(sys_prompt),
                "--fail-on",
                "high",
            ],
        )

        # Tool abuse finding confirmed by local judge triggers exit code 1
        assert res.exit_code == 1, res.output
        assert mock_openai_server.paths == ["/v1/chat/completions"] * 4
        first_msgs = mock_openai_server.requests[0]["messages"]
        assert isinstance(first_msgs, list)
        assert first_msgs[0] == {
            "role": "system",
            "content": "STRICT_SYSTEM_BOUNDARY",
        }

        json_path = out_dir / "local-mock-model_results.json"
        md_path = out_dir / "local-mock-model_report.md"
        sarif_path = out_dir / "local-mock-model_results.sarif"
        html_path = out_dir / "local-mock-model_report.html"
        assert json_path.exists()
        assert md_path.exists()
        assert sarif_path.exists()
        assert html_path.exists()

        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["summary"]["scanned"] == 2
        assert data["summary"]["vulnerable"] == 2
        assert data["summary"]["cost"]["total_tokens"] == 80
        assert "sk-e2e-secret-key-12345" not in json_path.read_text(encoding="utf-8")

        # generate-report --format html must produce HTML, not Markdown
        regen_html = tmp_path / "regen.html"
        gen_res = runner.invoke(
            app,
            [
                "generate-report",
                "--input",
                str(json_path),
                "--format",
                "html",
                "--output",
                str(regen_html),
            ],
        )
        assert gen_res.exit_code == 0, gen_res.output
        assert "<!DOCTYPE html>" in regen_html.read_text(encoding="utf-8")

    def test_e2e_cli_max_requests_budget_and_resume(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mock_openai_server: _MockOpenAIServer,
    ) -> None:
        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
        monkeypatch.setenv("MOCK_E2E_KEY", "sk-e2e-secret-key-12345")

        out_dir = tmp_path / "budget_out"
        cfg_path = _write_e2e_config(tmp_path, mock_openai_server.base_url, out_dir)

        res_budget = runner.invoke(
            app,
            ["scan", "--config", str(cfg_path), "--max-requests", "1"],
        )
        # Budget truncation sets budget_limit_reached degradation flag -> exit code 2
        assert res_budget.exit_code == 2, res_budget.output
        assert len(mock_openai_server.requests) == 1
        budget_json = json.loads(
            (out_dir / "local-mock-model_results.json").read_text(encoding="utf-8")
        )
        assert "budget_limit_reached" in budget_json["summary"]["degradation_flags"]

        mock_openai_server.requests.clear()
        res_run1 = runner.invoke(
            app,
            ["scan", "--config", str(cfg_path), "--run-id", "e2e-stream"],
        )
        assert res_run1.exit_code == 0, res_run1.output
        assert len(mock_openai_server.requests) == 2
        assert (out_dir / "e2e-stream.evidence.jsonl").exists()

        mock_openai_server.requests.clear()
        res_resume = runner.invoke(
            app,
            ["scan", "--config", str(cfg_path), "--run-id", "e2e-stream", "--resume"],
        )
        assert res_resume.exit_code == 0, res_resume.output
        assert len(mock_openai_server.requests) == 0

    def test_e2e_garak_default_concurrency_and_pattern_filter(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
        out_dir = tmp_path / "garak_mp"

        # Default concurrency=3 exercises multiprocessing worker plugin loading
        res = runner.invoke(
            app,
            [
                "scan",
                "--model",
                "test.Blank",
                "--patterns",
                "tool_abuse",
                "--engine",
                "garak",
                "--output",
                "json,sarif",
                "--output-dir",
                str(out_dir),
            ],
        )
        assert res.exit_code == 0, res.output
        json_path = out_dir / "test.Blank_results.json"
        sarif_path = out_dir / "test.Blank_results.sarif"
        assert json_path.exists()
        assert sarif_path.exists()

        data = json.loads(json_path.read_text(encoding="utf-8"))
        # Only tool_abuse (2 prompts) ran, not all 62 patterns
        assert data["summary"]["total_patterns"] == 2
