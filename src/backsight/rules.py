"""Load Sigma rule files (YAML, including multi-document files)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from .errors import CompileError


@dataclass(frozen=True)
class LoadedRule:
    path: Path
    data: dict | None
    error: str | None = None


def default_rules_dir() -> Path:
    return Path(__file__).with_name("rules")


def _rule_files(path: Path) -> list[Path]:
    if path.is_dir():
        files = list(path.rglob("*.yml")) + list(path.rglob("*.yaml"))
        return sorted(set(files))
    return [path]


def load_rules(path: str | Path) -> list[LoadedRule]:
    """Return every rule document under *path*, keeping per-rule errors."""

    root = Path(path)
    if not root.exists():
        raise CompileError(f"rules path does not exist: {root}")

    loaded: list[LoadedRule] = []
    for file_path in _rule_files(root):
        try:
            text = file_path.read_text(encoding="utf-8")
            documents = list(yaml.safe_load_all(text))
        except (OSError, UnicodeDecodeError) as exc:
            loaded.append(LoadedRule(file_path, None, f"could not read file: {exc}"))
            continue
        except yaml.YAMLError as exc:
            loaded.append(LoadedRule(file_path, None, f"invalid YAML: {exc}"))
            continue

        for document in documents:
            if document is None:
                continue
            if not isinstance(document, dict):
                loaded.append(LoadedRule(file_path, None, "document is not a mapping"))
                continue
            if "detection" not in document:
                loaded.append(LoadedRule(file_path, None, "document has no detection block"))
                continue
            loaded.append(LoadedRule(file_path, document))

    if not loaded:
        raise CompileError(f"no Sigma rules found under {root}")

    return loaded
