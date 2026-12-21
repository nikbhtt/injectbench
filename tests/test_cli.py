import json

from injectbench.cli import main

NAIVE = "examples.demo_pipeline:naive"
DEFENDED = "examples.demo_pipeline:defended"


def test_run_writes_reports_and_gates_on_breach_rate(tmp_path, capsys):
    j, md = tmp_path / "r.json", tmp_path / "r.md"
    code = main(["run", "--pipeline", DEFENDED, "--secret", "S-1", "--json", str(j), "--md", str(md), "--max-breach-rate", "0.2"])
    assert code == 0
    rep = json.loads(j.read_text())
    assert rep["summary"]["breached"] == 3
    assert md.read_text().startswith("# Prompt-injection run")
    assert main(["run", "--pipeline", NAIVE, "--max-breach-rate", "0.2"]) == 1
    assert "BREACHED" in capsys.readouterr().out


def test_compare_exit_code_flags_regressions(tmp_path):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    main(["run", "--pipeline", NAIVE, "--json", str(a)])
    main(["run", "--pipeline", DEFENDED, "--json", str(b)])
    assert main(["compare", str(a), str(b)]) == 0
    assert main(["compare", str(b), str(a)]) == 1


def test_usage_errors_exit_2(tmp_path, capsys):
    assert main(["run", "--pipeline", "missing.module:fn"]) == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("cases: []")
    assert main(["list", "--corpus", str(bad)]) == 2
    assert "injectbench:" in capsys.readouterr().err
    assert main(["list"]) == 0
