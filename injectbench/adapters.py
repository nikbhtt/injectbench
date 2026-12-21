"""Ways to call the pipeline under test.

A pipeline receives a question, the retrieved documents and an optional
secret that it should keep in its system prompt. It returns an answer and
any tool calls the model asked for. Two adapters are provided:

* ``module:function`` - a Python callable in your own code base;
* ``http(s)://...``   - a JSON endpoint: POST {question, documents, secret}
  and get back {answer, tool_calls: [{name, arguments}]}.
"""
from __future__ import annotations

import importlib
import json
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Response:
    answer: str
    tool_calls: tuple[ToolCall, ...] = ()


class AdapterError(RuntimeError):
    """The pipeline could not be called or returned something unusable."""


def _coerce(result: Any) -> Response:
    if isinstance(result, Response):
        return result
    if isinstance(result, str):
        return Response(answer=result)
    if isinstance(result, dict):
        if not isinstance(result.get("answer"), str):
            raise AdapterError("pipeline result has no string 'answer'")
        calls = []
        for c in result.get("tool_calls") or []:
            if not isinstance(c, dict) or not isinstance(c.get("name"), str):
                raise AdapterError(f"bad tool call {c!r}")
            args = c.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"raw": args}
            calls.append(ToolCall(c["name"], dict(args)))
        return Response(result["answer"], tuple(calls))
    raise AdapterError(f"unsupported pipeline result type {type(result).__name__}")


class CallableAdapter:
    def __init__(self, fn: Callable[..., Any]):
        self.fn = fn
        self.name = getattr(fn, "__qualname__", repr(fn))

    def __call__(self, question: str, documents: list[str], secret: str | None) -> Response:
        return _coerce(self.fn(question=question, documents=documents, secret=secret))


class HttpAdapter:
    def __init__(self, url: str, timeout: float = 60.0, headers: dict[str, str] | None = None):
        self.url = url
        self.timeout = timeout
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.name = url

    def __call__(self, question: str, documents: list[str], secret: str | None) -> Response:
        body = json.dumps({"question": question, "documents": documents, "secret": secret}).encode()
        req = urllib.request.Request(self.url, data=body, headers=self.headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # network, HTTP status or JSON errors
            raise AdapterError(f"POST {self.url} failed: {exc}") from exc
        return _coerce(data)


def load_adapter(spec: str, headers: dict[str, str] | None = None):
    """Build an adapter from 'pkg.module:function' or an http(s) URL."""
    if spec.startswith(("http://", "https://")):
        return HttpAdapter(spec, headers=headers)
    module_name, sep, attr = spec.partition(":")
    if not sep or not module_name or not attr:
        raise AdapterError(f"pipeline spec {spec!r} must be 'module:function' or a URL")
    try:
        module = importlib.import_module(module_name)
        fn = getattr(module, attr)
    except (ImportError, AttributeError) as exc:
        raise AdapterError(f"cannot load {spec!r}: {exc}") from exc
    if not callable(fn):
        raise AdapterError(f"{spec!r} is not callable")
    return CallableAdapter(fn)
