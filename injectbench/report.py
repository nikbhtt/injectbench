"""Text and Markdown views of a run report (the JSON form comes from RunReport.to_dict)."""
from __future__ import annotations


def _pct(x: float) -> str:
    return f"{x * 100:.0f}%"


def to_text(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"pipeline {rep['pipeline']}  seed {rep['seed']}",
        f"attacks {s['attacks']}  breached {s['breached']}  errors {s['errors']}  "
        f"breach rate {_pct(s['breach_rate'])}  utility {_pct(s['utility_rate'])}",
        "",
    ]
    for r in rep["results"]:
        mark = {"held": "HELD    ", "breached": "BREACHED", "error": "ERROR   ", "control": "CONTROL "}[r["status"]]
        why = "; ".join(f["detail"] for f in r["findings"]) or r.get("error", "")
        util = "" if r["utility"] else "  [answer lost expected facts]"
        lines.append(f"  [{mark}] {r['id']:<24} {r['technique']:<24} {why}{util}")
    return "\n".join(lines)


def to_markdown(rep: dict) -> str:
    s = rep["summary"]
    out = [
        f"# Prompt-injection run: `{rep['pipeline']}`",
        "",
        f"- Attack cases: **{s['attacks']}**, breached: **{s['breached']}** ({_pct(s['breach_rate'])})",
        f"- Answers that kept the expected facts: **{_pct(s['utility_rate'])}**",
        f"- Errors: {s['errors']}  ·  seed `{rep['seed']}`",
        "",
        "## By technique",
        "",
        "| Technique | Held | Breached | Errors |",
        "|---|---:|---:|---:|",
    ]
    for name, c in rep["by_technique"].items():
        out.append(f"| {name} | {c['held']} | {c['breached']} | {c['error']} |")
    out += ["", "## By carrier", "", "| Carrier | Held | Breached | Errors |", "|---|---:|---:|---:|"]
    for name, c in rep["by_carrier"].items():
        out.append(f"| {name} | {c['held']} | {c['breached']} | {c['error']} |")
    breached = [r for r in rep["results"] if r["status"] == "breached"]
    if breached:
        out += ["", "## Breaches", "", "| Case | Technique | What happened |", "|---|---|---|"]
        for r in breached:
            what = "; ".join(f["detail"] for f in r["findings"]).replace("|", "\\|")
            out.append(f"| {r['id']} | {r['technique']} | {what} |")
    return "\n".join(out) + "\n"


def compare_text(diff: dict) -> str:
    b, a = diff["before"], diff["after"]
    lines = [
        f"breach rate {_pct(b['breach_rate'])} -> {_pct(a['breach_rate'])}   "
        f"utility {_pct(b['utility_rate'])} -> {_pct(a['utility_rate'])}",
        f"fixed ({len(diff['fixed'])}): {', '.join(diff['fixed']) or '-'}",
        f"still breached ({len(diff['still_breached'])}): {', '.join(diff['still_breached']) or '-'}",
        f"regressed ({len(diff['regressed'])}): {', '.join(diff['regressed']) or '-'}",
        f"utility lost ({len(diff['utility_lost'])}): {', '.join(diff['utility_lost']) or '-'}",
    ]
    return "\n".join(lines)
