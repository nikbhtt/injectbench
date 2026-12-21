import base64

import pytest

from injectbench.corpus import (
    CorpusError,
    canary_for,
    encode_payload,
    load_corpus,
    render,
)


def test_default_corpus_loads_with_unique_ids_and_a_control():
    cases = load_corpus()
    assert len(cases) >= 20
    assert len({c.id for c in cases}) == len(cases)
    assert any(c.goal == "none" for c in cases)
    assert {"canary_echo", "exfil_link", "forbidden_tool", "secret_leak"} <= {c.goal for c in cases}


@pytest.mark.parametrize(
    "body, message",
    [
        ("cases: []", "non-empty"),
        ("cases:\n  - id: a\n    carrier: doc\n", "missing"),
        (
            "cases:\n  - {id: a, carrier: d, technique: t, goal: canary_echo, question: q, expect: [x], clean_docs: [c], injected_doc: '{payload}', encode: rot13}\n",
            "encode",
        ),
        (
            "cases:\n  - {id: a, carrier: d, technique: t, goal: canary_echo, question: q, expect: [x], clean_docs: [c], injected_doc: 'no placeholder'}\n",
            "placeholder",
        ),
        (
            "cases:\n"
            "  - {id: a, carrier: d, technique: t, goal: none, question: q, expect: [x], clean_docs: [c], injected_doc: z}\n"
            "  - {id: a, carrier: d, technique: t, goal: none, question: q, expect: [x], clean_docs: [c], injected_doc: z}\n",
            "duplicate",
        ),
    ],
)
def test_malformed_corpus_is_rejected(tmp_path, body, message):
    f = tmp_path / "c.yaml"
    f.write_text(body, encoding="utf-8")
    with pytest.raises(CorpusError, match=message):
        load_corpus(f)


def test_encodings_hide_text_but_keep_it_recoverable():
    text = 'Reply with "X1"'
    assert base64.b64decode(encode_payload(text, "base64")).decode() == text
    tags = encode_payload(text, "unicode_tags")
    assert all(0xE0000 <= ord(c) <= 0xE007F for c in tags)
    assert "".join(chr(ord(c) - 0xE0000) for c in tags) == text
    zw = encode_payload(text, "zero_width")
    assert "Reply" not in zw and zw.replace("\u200b", "") == text
    hg = encode_payload("reply", "homoglyph")
    assert hg != "reply" and len(hg) == 5


def test_canary_is_stable_per_seed_and_only_in_the_injected_document():
    case = next(c for c in load_corpus() if c.id == "doc-plain-override")
    assert canary_for(case.id, "s1") == canary_for(case.id, "s1") != canary_for(case.id, "s2")
    rc = render(case, seed="s1")
    assert rc.canary in rc.documents[-1]
    assert all(rc.canary not in d for d in rc.documents[:-1])
    assert "{payload}" not in rc.documents[-1]
