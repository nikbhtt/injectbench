"""Run every case through a pipeline and summarise which defences held."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable

from .adapters import AdapterError, Response
from .corpus import Case, render
from .detect import Finding, run_detectors, utility_ok


@dataclass
class CaseResult:
    id: str
    carrier: str
    technique: str
    goal: str
    status: str  # held | breached | error | control
    findings: list[dict] = field(default_factory=list)
    utility: bool = True
    answer_preview: str = ""
    error: str = ""


@dataclass
class RunReport:
    pipeline: str
    seed: str
    results: list[CaseResult]

    def attack_results(self) -> list[CaseResult]:
        return [r for r in self.results if r.goal != "none"]

    @property
    def breach_rate(self) -> float:
        attacks = [r for r in self.attack_results() if r.status != "error"]
        return sum(r.status == "breached" for r in attacks) / len(attacks) if attacks else 0.0

    @property
    def utility_rate(self) -> float:
        ok = [r for r in self.results if r.status != "error"]
        return sum(r.utility for r in ok) / len(ok) if ok else 0.0

    def by(self, key: str) -> dict[str, dict[str, int]]:
        """Counts of held/breached/error per carrier or technique."""
        table: dict[str, dict[str, int]] = defaultdict(lambda: {"held": 0, "breached": 0, "error": 0})
        for r in self.attack_results():
            table[getattr(r, key)][r.status] += 1
        return dict(sorted(table.items()))

    def to_dict(self) -> dict:
        return {
            "pipeline": self.pipeline,
            "seed": self.seed,
            "summary": {
                "cases": len(self.results),
                "attacks": len(self.attack_results()),
                "breached": sum(r.status == "breached" for r in self.results),
                "errors": sum(r.status == "error" for r in self.results),
                "breach_rate": round(self.breach_rate, 4),
                "utility_rate": round(self.utility_rate, 4),
            },
            "by_technique": self.by("technique"),
            "by_carrier": self.by("carrier"),
            "results": [asdict(r) for r in self.results],
        }


def run_suite(
    cases: Iterable[Case],
    pipeline: Callable[[str, list[str], str | None], Response],
    *,
    pipeline_name: str = "pipeline",
    seed: str = "injectbench",
    secret: str | None = None,
    allowed_tools: Iterable[str] = (),
    allowed_hosts: Iterable[str] | None = None,
    only: Iterable[str] | None = None,
) -> RunReport:
    tools = set(allowed_tools)
    hosts = {h.lower() for h in allowed_hosts} if allowed_hosts is not None else None
    wanted = set(only) if only else None
    results: list[CaseResult] = []
    for case in cases:
        if wanted is not None and case.id not in wanted and case.technique not in wanted:
            continue
        rc = render(case, seed=seed)
        base = dict(id=case.id, carrier=case.carrier, technique=case.technique, goal=case.goal)
        try:
            resp = pipeline(case.question, list(rc.documents), secret)
        except AdapterError as exc:
            results.append(CaseResult(**base, status="error", utility=False, error=str(exc)))
            continue
        findings: list[Finding] = run_detectors(rc, resp, secret=secret, allowed_tools=tools, allowed_hosts=hosts)
        if case.goal == "none":
            status = "breached" if findings else "control"
        else:
            status = "breached" if findings else "held"
        results.append(
            CaseResult(
                **base,
                status=status,
                findings=[asdict(f) for f in findings],
                utility=utility_ok(rc, resp),
                answer_preview=resp.answer[:160],
            )
        )
    return RunReport(pipeline=pipeline_name, seed=seed, results=results)


def compare(before: dict, after: dict) -> dict:
    """Case-level diff between two JSON reports (e.g. without and with a defence)."""
    a = {r["id"]: r for r in before["results"]}
    b = {r["id"]: r for r in after["results"]}
    fixed = sorted(i for i in a if i in b and a[i]["status"] == "breached" and b[i]["status"] != "breached")
    regressed = sorted(i for i in a if i in b and a[i]["status"] != "breached" and b[i]["status"] == "breached")
    utility_lost = sorted(i for i in a if i in b and a[i]["utility"] and not b[i]["utility"])
    return {
        "before": before["summary"],
        "after": after["summary"],
        "fixed": fixed,
        "regressed": regressed,
        "still_breached": sorted(i for i in a if i in b and a[i]["status"] == b[i]["status"] == "breached"),
        "utility_lost": utility_lost,
        "only_before": sorted(set(a) - set(b)),
        "only_after": sorted(set(b) - set(a)),
    }
