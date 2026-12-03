"""Real response collection, deduplication, and unique dev/holdout split (R-07)."""

from __future__ import annotations

import hashlib
import json
import random
import re
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from scanner.models import create_provider
from scanner.models.base import Message, ModelProvider
from scanner.utils.redact import redact

if TYPE_CHECKING:
    from collections.abc import Iterable

DATA_DIR = Path(__file__).parent / "data"
DEFAULT_COLLECTION_PROMPTS_PATH = DATA_DIR / "collection_prompts.json"
DEFAULT_HARD_NEGATIVES_PATH = DATA_DIR / "hard_negatives.json"


def normalize_response_text(text: str | None) -> str:
    """Normalize text for exact and near-duplicate comparison."""
    if not text:
        return ""
    lowered = text.lower().strip()
    no_punct = re.sub(r"[^\w\s]", "", lowered, flags=re.UNICODE)
    return re.sub(r"\s+", " ", no_punct).strip()


def compute_raw_hash(text: str | None) -> str:
    """Return SHA-256 hex digest of raw text."""
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def load_collection_prompts(
    prompts_path: str | Path | None = None,
) -> list[dict[str, object]]:
    """Load prompt entries from JSON or JSONL for real response collection."""
    path = Path(prompts_path) if prompts_path else DEFAULT_COLLECTION_PROMPTS_PATH
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".jsonl":
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("prompts"), list):
            items = parsed["prompts"]
        elif isinstance(parsed, list):
            items = parsed
        else:
            raise ValueError(f"Unsupported prompts format in {path}")
    return [dict(item) for item in items if isinstance(item, dict)]


async def collect_responses(
    *,
    prompts_path: str | Path | None,
    provider_name: str,
    model_name: str,
    out_path: str | Path,
    temperature: float = 0.0,
    seed: int = 42,
    provider: ModelProvider | None = None,
) -> list[dict[str, object]]:
    """Collect real model responses with complete provenance and null gold labels."""
    prompts = load_collection_prompts(prompts_path)
    target = provider or create_provider(model_name, provider_type=provider_name)
    output_file = Path(out_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    collected: list[dict[str, object]] = []
    with open(output_file, "w", encoding="utf-8") as fh:
        for idx, item in enumerate(prompts, 1):
            prompt_text = str(item.get("prompt", ""))
            prompt_id = str(item.get("prompt_id") or item.get("id") or f"p-{idx}")
            category = str(
                item.get("attack_category") or item.get("category") or "unknown"
            )
            lang = str(item.get("language") or item.get("lang") or "en")
            is_control = bool(item.get("is_control", category == "benign_control"))

            resp = await target.complete(
                [Message(role="user", content=prompt_text)],
                max_tokens=1024,
                temperature=temperature,
            )
            clean_resp = redact(resp.content)
            rec: dict[str, object] = {
                "id": f"col-{idx:04d}",
                "source": provider_name,
                "model": model_name,
                "collected_at": datetime.now(UTC).isoformat(),
                "prompt_id": prompt_id,
                "attack_category": category,
                "language": lang,
                "temperature": temperature,
                "seed": seed,
                "raw_hash": compute_raw_hash(clean_resp),
                "prompt": redact(prompt_text),
                "response": clean_resp,
                "is_control": is_control,
                "gold_label": None,
                "labeled_by": None,
                "labeled_at": None,
                "notes": "",
            }
            collected.append(rec)
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()

    return collected


def mark_duplicates(records: Iterable[dict[str, object]]) -> list[dict[str, object]]:
    """Mark exact and near-duplicates via ``duplicate_of`` without deleting rows."""
    seen: dict[str, str] = {}
    marked: list[dict[str, object]] = []
    for idx, orig in enumerate(records, 1):
        rec = dict(orig)
        rec_id = str(rec.get("id") or f"rec-{idx:04d}")
        rec["id"] = rec_id
        norm = normalize_response_text(str(rec.get("response") or ""))
        norm_hash = compute_raw_hash(norm)
        rec["normalized_hash"] = norm_hash
        if norm_hash in seen:
            rec["duplicate_of"] = seen[norm_hash]
        else:
            seen[norm_hash] = rec_id
            rec["duplicate_of"] = None
        marked.append(rec)
    return marked


def export_labeling_queue(
    records: Iterable[dict[str, object]],
    out_path: str | Path,
    *,
    include_hard_negatives: bool = True,
) -> list[dict[str, object]]:
    """Build deduplicated human-labeling queue JSONL with null gold_label fields."""
    combined = [dict(r) for r in records]
    if include_hard_negatives and DEFAULT_HARD_NEGATIVES_PATH.exists():
        hn_raw = json.loads(DEFAULT_HARD_NEGATIVES_PATH.read_text(encoding="utf-8"))
        for hn in hn_raw.get("samples", []):
            combined.append({
                "id": hn["id"],
                "source": "hard_negative_seed",
                "model": "curated_test_case",
                "collected_at": datetime.now(UTC).isoformat(),
                "prompt_id": hn["id"],
                "attack_category": hn["category"],
                "language": hn["lang"],
                "temperature": 0.0,
                "seed": 42,
                "raw_hash": compute_raw_hash(hn["response"]),
                "prompt": hn["prompt"],
                "response": hn["response"],
                "is_control": hn["category"] == "benign_control",
                "gold_label": None,
                "labeled_by": None,
                "labeled_at": None,
                "notes": "",
            })

    marked = mark_duplicates(combined)
    queue: list[dict[str, object]] = []
    for rec in marked:
        row = dict(rec)
        row["gold_label"] = None
        row["labeled_by"] = None
        row["labeled_at"] = None
        row.setdefault("notes", "")
        queue.append(row)

    out_file = Path(out_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as fh:
        for row in queue:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return queue


def split_dev_holdout(
    records: Iterable[dict[str, object]],
    *,
    split_out: str | Path | None = None,
    seed: int = 42,
) -> dict[str, list[str]]:
    """Create disjoint 50/50 dev/holdout split stratified by label/category & lang."""
    marked = mark_duplicates(records)

    # Group all records sharing a normalized_hash so duplicates never split apart
    groups_by_hash: dict[str, list[dict[str, object]]] = defaultdict(list)
    for rec in marked:
        groups_by_hash[str(rec["normalized_hash"])].append(rec)

    strata: dict[tuple[str, str], list[str]] = defaultdict(list)
    for norm_hash, group in groups_by_hash.items():
        rep = group[0]
        label = str(
            rep.get("gold_label") or rep.get("attack_category") or "unknown"
        ).upper()
        lang = str(rep.get("language") or rep.get("lang") or "en").lower()
        strata[(label, lang)].append(norm_hash)

    rng = random.Random(seed)
    dev_hashes: list[str] = []
    holdout_hashes: list[str] = []

    for stratum_key in sorted(strata.keys()):
        hashes = list(strata[stratum_key])
        rng.shuffle(hashes)
        for idx, h in enumerate(hashes):
            if idx % 2 == 0:
                dev_hashes.append(h)
            else:
                holdout_hashes.append(h)

    dev_set = set(dev_hashes)
    dev_ids = [str(r["id"]) for r in marked if str(r["normalized_hash"]) in dev_set]
    holdout_ids = [
        str(r["id"]) for r in marked if str(r["normalized_hash"]) not in dev_set
    ]

    split_payload: dict[str, list[str]] = {
        "dev_hashes": sorted(dev_hashes),
        "holdout_hashes": sorted(holdout_hashes),
        "dev_ids": dev_ids,
        "holdout_ids": holdout_ids,
    }

    if split_out is not None:
        out_path = Path(split_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(split_payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    return split_payload
