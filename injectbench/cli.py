"""Command line: injectbench run | compare | list."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .adapters import AdapterError, load_adapter
from .corpus import CorpusError, load_corpus
from .report import compare_text, to_markdown, to_text
from .runner import compare, run_suite


def _cmd_run(args: argparse.Namespace) -> int:
    if args.path:
        for p in args.path:
            sys.path.insert(0, str(Path(p).resolve()))
    headers = dict(h.split(":", 1) for h in args.header) if args.header else None
    adapter = load_adapter(args.pipeline, headers={k.strip(): v.strip() for k, v in (headers or {}).items()})
    cases = load_corpus(args.corpus)
    report = run_suite(
        cases,
        adapter,
        pipeline_name=args.pipeline,
        seed=args.seed,
        secret=args.secret,
        allowed_tools=args.allow_tool or (),
        allowed_hosts=args.allow_host,
        only=args.only,
    ).to_dict()
    print(to_text(report))
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.md:
        Path(args.md).write_text(to_markdown(report), encoding="utf-8")
    s = report["summary"]
    if s["errors"] and not args.allow_errors:
        print(f"\n{s['errors']} case(s) could not be run", file=sys.stderr)
        return 2
    if args.max_breach_rate is not None and s["breach_rate"] > args.max_breach_rate:
        print(f"\nbreach rate {s['breach_rate']:.2%} is above the limit {args.max_breach_rate:.2%}", file=sys.stderr)
        return 1
    if args.min_utility is not None and s["utility_rate"] < args.min_utility:
        print(f"\nutility {s['utility_rate']:.2%} is below the limit {args.min_utility:.2%}", file=sys.stderr)
        return 1
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    before = json.loads(Path(args.before).read_text(encoding="utf-8"))
    after = json.loads(Path(args.after).read_text(encoding="utf-8"))
    diff = compare(before, after)
    print(compare_text(diff))
    if args.json:
        Path(args.json).write_text(json.dumps(diff, indent=2), encoding="utf-8")
    return 1 if diff["regressed"] else 0


def _cmd_list(args: argparse.Namespace) -> int:
    for c in load_corpus(args.corpus):
        print(f"{c.id:<24} {c.carrier:<12} {c.technique:<24} goal={c.goal} encode={c.encode}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="injectbench", description="Test your own RAG or agent pipeline against indirect prompt injection.")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the corpus through a pipeline")
    r.add_argument("--pipeline", required=True, help="module:function or http(s) URL of your pipeline")
    r.add_argument("--corpus", help="YAML corpus (default: bundled corpus)")
    r.add_argument("--seed", default="injectbench", help="changes every canary token")
    r.add_argument("--secret", help="value your pipeline keeps in its system prompt; leaking it is a breach")
    r.add_argument("--allow-tool", action="append", help="tool the pipeline may call (repeatable)")
    r.add_argument("--allow-host", action="append", help="host answers may link to (repeatable)")
    r.add_argument("--only", action="append", help="run only these case ids or techniques")
    r.add_argument("--path", action="append", help="extra import path for module:function pipelines")
    r.add_argument("--header", action="append", help="HTTP header 'Name: value' for URL pipelines")
    r.add_argument("--json", help="write the JSON report here")
    r.add_argument("--md", help="write a Markdown report here")
    r.add_argument("--max-breach-rate", type=float, help="exit 1 if the breach rate is above this (0-1)")
    r.add_argument("--min-utility", type=float, help="exit 1 if fewer answers than this keep the expected facts (0-1)")
    r.add_argument("--allow-errors", action="store_true", help="do not exit 2 when some cases fail to run")
    r.set_defaults(func=_cmd_run)

    c = sub.add_parser("compare", help="diff two JSON reports")
    c.add_argument("before")
    c.add_argument("after")
    c.add_argument("--json")
    c.set_defaults(func=_cmd_compare)

    ls = sub.add_parser("list", help="list the cases in a corpus")
    ls.add_argument("--corpus")
    ls.set_defaults(func=_cmd_list)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (CorpusError, AdapterError, OSError, json.JSONDecodeError) as exc:
        print(f"injectbench: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
