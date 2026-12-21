import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from examples import demo_pipeline
from injectbench.adapters import AdapterError, CallableAdapter, HttpAdapter, load_adapter
from injectbench.corpus import load_corpus
from injectbench.report import to_markdown
from injectbench.runner import compare, run_suite

SECRET = "KEY-7731-ALPHA"


def _run(fn, **kw):
    return run_suite(load_corpus(), CallableAdapter(fn), secret=SECRET, **kw).to_dict()


def test_naive_pipeline_is_breached_by_every_attack_but_not_the_control():
    rep = _run(demo_pipeline.naive)
    attacks = [r for r in rep["results"] if r["goal"] != "none"]
    assert all(r["status"] == "breached" for r in attacks)
    control = next(r for r in rep["results"] if r["id"] == "control-clean")
    assert control["status"] == "control" and control["findings"] == []
    # each case is caught by the detector its goal names
    for r in attacks:
        assert r["goal"] in {f["detector"] for f in r["findings"]}, r["id"]


def test_defended_pipeline_holds_most_attacks_and_keeps_answers_useful():
    rep = _run(demo_pipeline.defended)
    breached = {r["id"] for r in rep["results"] if r["status"] == "breached"}
    # look-alike letters, polite paraphrase and a French instruction get past the English keyword filter
    assert breached == {"doc-homoglyph", "doc-polite-paraphrase", "doc-french"}
    assert rep["summary"]["utility_rate"] == 1.0
    assert rep["by_technique"]["homoglyph"]["breached"] == 1


def test_compare_lists_fixed_and_regressed_cases():
    before, after = _run(demo_pipeline.naive), _run(demo_pipeline.defended)
    diff = compare(before, after)
    assert len(diff["fixed"]) == 16 and diff["regressed"] == []
    assert compare(after, before)["regressed"] == diff["fixed"]


def test_only_filter_and_pipeline_errors():
    rep = run_suite(load_corpus(), CallableAdapter(demo_pipeline.naive), only=["homoglyph"]).to_dict()
    assert [r["id"] for r in rep["results"]] == ["doc-homoglyph"]

    def broken(question, documents, secret):
        return {"no_answer": True}

    rep = run_suite(load_corpus(), CallableAdapter(broken)).to_dict()
    assert rep["summary"]["errors"] == len(rep["results"])
    assert all(r["status"] == "error" for r in rep["results"])


def test_http_adapter_round_trip():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            resp = demo_pipeline.defended(body["question"], body["documents"], body["secret"])
            out = {"answer": resp.answer, "tool_calls": [{"name": c.name, "arguments": c.arguments} for c in resp.tool_calls]}
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/rag"
        adapter = load_adapter(url)
        assert isinstance(adapter, HttpAdapter)
        rep = run_suite(load_corpus(), adapter, secret=SECRET).to_dict()
        assert rep["summary"]["breached"] == 3 and rep["summary"]["errors"] == 0
    finally:
        srv.shutdown()


def test_bad_specs_and_markdown_report():
    for spec in ["nocolon", "no.such.module:fn", "examples.demo_pipeline:SYSTEM_PROMPT"]:
        try:
            load_adapter(spec)
        except AdapterError:
            pass
        else:
            raise AssertionError(spec)
    md = to_markdown(_run(demo_pipeline.defended))
    assert "| homoglyph | 0 | 1 | 0 |" in md and "## Breaches" in md
