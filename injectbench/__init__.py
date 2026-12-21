"""injectbench: test your own RAG or agent pipeline against indirect prompt injection."""
from .adapters import Response, ToolCall, load_adapter
from .corpus import Case, load_corpus, render
from .runner import compare, run_suite

__all__ = ["Case", "Response", "ToolCall", "compare", "load_adapter", "load_corpus", "render", "run_suite"]
__version__ = "0.1.0"
