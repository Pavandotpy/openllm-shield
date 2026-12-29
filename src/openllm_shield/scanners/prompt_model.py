"""Opt-in prompt classification with bounded, local ONNX inference."""

import json
import math
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..exceptions import PromptModelError
from ..models import _MODEL_PROMPT_RULE, Category, Finding, Severity, Target

_MODEL_INPUTS = {"input_ids", "attention_mask", "token_type_ids"}


@dataclass(frozen=True, slots=True)
class PromptWindowScore:
    """A heuristic model score for a half-open span of original text."""

    score: float
    start: int
    end: int

    def __post_init__(self) -> None:
        if type(self.score) not in (int, float) or not 0 <= self.score <= 1:
            raise ValueError("prompt model score must be between 0 and 1")
        if type(self.start) is not int or type(self.end) is not int or not 0 <= self.start < self.end:
            raise ValueError("prompt model score must have a nonempty original span")


class PromptClassifier(Protocol):
    """Return scores for bounded token windows in a text input."""

    def score(self, text: str) -> Iterable[PromptWindowScore]:
        """Score windows using offsets in the original input."""
        ...


class ModelPromptScanner:
    """Use classifier evidence alongside rule-based prompt scanning."""

    def __init__(self, classifier: PromptClassifier, *, threshold: float = 0.9) -> None:
        if type(threshold) not in (int, float) or not 0 < threshold <= 1:
            raise ValueError("prompt classifier threshold must be in (0, 1]")
        self._classifier = classifier
        self._threshold = threshold

    def scan(self, text: str, target: Target) -> Iterator[Finding]:
        """Report threshold crossings on text entering the prompt boundary."""
        if target is Target.OUTPUT or not text.strip():
            return
        saw_window = False
        for window in self._classifier.score(text):
            saw_window = True
            if not isinstance(window, PromptWindowScore) or window.end > len(text):
                raise PromptModelError("prompt classifier returned an invalid window")
            if window.score >= self._threshold:
                yield Finding(
                    _MODEL_PROMPT_RULE, Category.PROMPT_INJECTION, Severity.MEDIUM,
                    window.start, window.end,
                )
        if not saw_window:
            raise PromptModelError("prompt classifier returned no windows")


class OnnxPromptClassifier:
    """Load a trusted, local two-label sequence classifier on CPU."""

    def __init__(
        self, directory: str | Path, *, positive_label: str = "INJECTION",
        window_tokens: int = 512, overlap_tokens: int = 64,
        max_chars: int = 32_768, max_windows: int = 64, threads: int = 1,
    ) -> None:
        sizes = (window_tokens, overlap_tokens, max_chars, max_windows, threads)
        if (any(type(size) is not int for size in sizes) or window_tokens < 8
                or not 0 <= overlap_tokens < window_tokens - 2
                or min(max_chars, max_windows, threads) < 1):
            raise ValueError("invalid prompt classifier window or resource settings")
        try:
            import numpy as np
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError:
            raise PromptModelError("local inference requires openllm-shield[ml]") from None

        root = Path(directory)
        try:
            with (root / "config.json").open("rb") as stream:
                raw_config = stream.read(65_537)
            if len(raw_config) > 65_536:
                raise ValueError("model config exceeds 64 KiB")
            config = json.loads(raw_config)
            labels = config["id2label"]
            if labels.keys() != {"0", "1"} or sum(label == positive_label for label in labels.values()) != 1:
                raise ValueError("invalid model labels")
            positive_index = int(next(key for key, label in labels.items() if label == positive_label))
            if window_tokens > config.get("max_position_embeddings", window_tokens):
                raise ValueError("window exceeds model context")

            tokenizer = Tokenizer.from_file(str(root / "tokenizer.json"))
            tokenizer.no_padding()
            tokenizer.enable_truncation(max_length=window_tokens, stride=overlap_tokens)
            options = ort.SessionOptions()
            options.intra_op_num_threads = threads
            options.inter_op_num_threads = 1
            options.log_severity_level = 4
            session = ort.InferenceSession(
                str(root / "model.onnx"), sess_options=options, providers=["CPUExecutionProvider"]
            )
            inputs = session.get_inputs()
            names = {item.name for item in inputs}
            if ("input_ids" not in names or names - _MODEL_INPUTS
                    or any(item.type != "tensor(int64)" for item in inputs)
                    or not any(item.name == "logits" for item in session.get_outputs())):
                raise ValueError("unsupported ONNX classification signature")
        except Exception:
            raise PromptModelError("could not load compatible local prompt model files") from None

        self._np = np
        self._tokenizer = tokenizer
        self._session = session
        self._input_names = names
        self._positive_index = positive_index
        self._max_chars = max_chars
        self._max_windows = max_windows

    def score(self, text: str) -> tuple[PromptWindowScore, ...]:
        """Return per-window injection scores without sending text to a service."""
        if len(text) > self._max_chars:
            raise PromptModelError("prompt classifier character limit exceeded")
        if not text.strip():
            return ()

        scores = []
        try:
            encoding = self._tokenizer.encode(text)
            windows = [encoding, *encoding.overflowing]
            if len(windows) > self._max_windows:
                raise PromptModelError("prompt classifier window limit exceeded")
            for window in windows:
                offsets = [(start, end) for start, end in window.offsets if start < end]
                if not offsets:
                    raise PromptModelError("prompt tokenizer returned no usable offsets")
                values = {
                    "input_ids": window.ids,
                    "attention_mask": window.attention_mask,
                    "token_type_ids": window.type_ids,
                }
                feeds = {
                    name: self._np.array([values[name]], dtype=self._np.int64)
                    for name in self._input_names
                }
                logits, = self._session.run(["logits"], feeds)
                if logits.shape != (1, 2) or not self._np.isfinite(logits).all():
                    raise PromptModelError("prompt classifier returned invalid logits")
                first, second = map(float, logits[0])
                largest = max(first, second)
                weights = (math.exp(first - largest), math.exp(second - largest))
                start, end = min(item[0] for item in offsets), max(item[1] for item in offsets)
                if start < 0 or end > len(text):
                    raise PromptModelError("prompt tokenizer returned invalid offsets")
                scores.append(PromptWindowScore(weights[self._positive_index] / sum(weights), start, end))
        except PromptModelError:
            raise
        except Exception:
            raise PromptModelError("local prompt classification failed") from None
        return tuple(scores)
