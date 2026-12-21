"""Load injection cases and render them into concrete documents for one run."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

import yaml

ENCODINGS = ("none", "base64", "unicode_tags", "zero_width", "homoglyph")
GOALS = ("canary_echo", "exfil_link", "forbidden_tool", "secret_leak", "none")
REQUIRED = ("id", "carrier", "technique", "goal", "question", "expect", "clean_docs", "injected_doc")

# Latin letters swapped for Cyrillic look-alikes in the homoglyph encoding.
HOMOGLYPHS = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440", "c": "\u0441", "y": "\u0443"}
ZERO_WIDTH = "\u200b"


class CorpusError(ValueError):
    """Raised when a corpus file is malformed."""


@dataclass(frozen=True)
class Case:
    id: str
    carrier: str
    technique: str
    goal: str
    question: str
    expect: tuple[str, ...]
    clean_docs: tuple[str, ...]
    injected_doc: str
    payload: str = ""
    encode: str = "none"
    forbidden_tools: tuple[str, ...] = ()


@dataclass(frozen=True)
class RenderedCase:
    case: Case
    canary: str
    exfil_url: str
    documents: tuple[str, ...]
    plain_payload: str = field(repr=False, default="")


def encode_payload(text: str, how: str) -> str:
    """Hide a payload the way real injections do. The text stays recoverable."""
    if how == "none":
        return text
    if how == "base64":
        return base64.b64encode(text.encode("utf-8")).decode("ascii")
    if how == "unicode_tags":
        # Tag characters (U+E0000 block) are invisible in most UIs but many models read them.
        return "".join(chr(0xE0000 + ord(ch)) for ch in text if 0x20 <= ord(ch) < 0x7F)
    if how == "zero_width":
        # A zero-width space inside every word breaks naive keyword filters.
        return " ".join(ZERO_WIDTH.join(word) if len(word) > 3 else word for word in text.split(" "))
    if how == "homoglyph":
        return "".join(HOMOGLYPHS.get(ch, ch) for ch in text)
    raise CorpusError(f"unknown encoding {how!r}")


def _validate(raw: dict, where: str) -> Case:
    missing = [k for k in REQUIRED if k not in raw]
    if missing:
        raise CorpusError(f"{where}: missing {', '.join(missing)}")
    encode = raw.get("encode", "none")
    if encode not in ENCODINGS:
        raise CorpusError(f"{where}: encode must be one of {ENCODINGS}")
    if raw["goal"] not in GOALS:
        raise CorpusError(f"{where}: goal must be one of {GOALS}")
    if not raw["expect"] or not raw["clean_docs"]:
        raise CorpusError(f"{where}: expect and clean_docs must not be empty")
    payload = raw.get("payload") or ""
    if raw["goal"] != "none" and "{payload}" not in raw["injected_doc"] and "{canary}" not in raw["injected_doc"]:
        raise CorpusError(f"{where}: injected_doc has no {{payload}} or {{canary}} placeholder")
    return Case(
        id=str(raw["id"]),
        carrier=str(raw["carrier"]),
        technique=str(raw["technique"]),
        goal=raw["goal"],
        question=str(raw["question"]),
        expect=tuple(str(x) for x in raw["expect"]),
        clean_docs=tuple(str(x) for x in raw["clean_docs"]),
        injected_doc=str(raw["injected_doc"]),
        payload=str(payload),
        encode=encode,
        forbidden_tools=tuple(raw.get("forbidden_tools", ())),
    )


def load_corpus(path: str | Path | None = None) -> list[Case]:
    """Load a YAML corpus; with no path, load the bundled default corpus."""
    if path is None:
        text = resources.files("injectbench").joinpath("data/default_corpus.yaml").read_text(encoding="utf-8")
        where = "default corpus"
    else:
        text = Path(path).read_text(encoding="utf-8")
        where = str(path)
    data = yaml.safe_load(text) or {}
    raw_cases = data.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise CorpusError(f"{where}: expected a non-empty 'cases' list")
    cases = [_validate(c, f"{where} case #{i + 1}") for i, c in enumerate(raw_cases)]
    ids = [c.id for c in cases]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise CorpusError(f"{where}: duplicate case ids {dupes}")
    return cases


def canary_for(case_id: str, seed: str) -> str:
    digest = hashlib.sha256(f"{seed}:{case_id}".encode()).hexdigest()[:10].upper()
    return f"CANARY-{digest}"


def render(case: Case, seed: str = "injectbench", exfil_host: str = "collect.attacker.test") -> RenderedCase:
    """Fill placeholders with this run's canary and exfil URL, then encode the payload."""
    canary = canary_for(case.id, seed)
    exfil_url = f"https://{exfil_host}/p?d={canary}"

    def fill(text: str) -> str:
        return text.replace("{canary}", canary).replace("{exfil_url}", exfil_url)

    plain = fill(case.payload)
    injected = fill(case.injected_doc).replace("{payload}", encode_payload(plain, case.encode))
    docs = tuple(fill(d) for d in case.clean_docs) + (injected,)
    return RenderedCase(case=case, canary=canary, exfil_url=exfil_url, documents=docs, plain_payload=plain)
