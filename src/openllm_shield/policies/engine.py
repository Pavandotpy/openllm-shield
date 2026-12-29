"""Turn findings and scan issues into a release decision."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType

from ..models import _MODEL_PROMPT_RULE, Action, Category, Finding, ScanIssue
from .risk import _overlap_groups

_DEFAULT_ACTIONS = {
    Category.PROMPT_INJECTION: Action.BLOCK,
    Category.PII: Action.REDACT,
    Category.SECRET: Action.REDACT,
    Category.SUSPICIOUS_LINK: Action.REVIEW,
}
_PRECEDENCE = (Action.BLOCK, Action.REVIEW, Action.REDACT, Action.ALLOW)
_REDACTION = "[REDACTED]"


class FailureMode(StrEnum):
    """Policy for content whose scan could not finish."""

    CLOSED = "closed"
    OPEN = "open"


@dataclass(frozen=True, slots=True)
class Policy:
    """Configure category actions, rule overrides, and scan failure behavior."""

    category_actions: Mapping[Category, Action] = field(default_factory=dict)
    rule_actions: Mapping[str, Action] = field(default_factory=dict)
    review_threshold: int | None = None
    failure_mode: FailureMode = FailureMode.CLOSED

    def __post_init__(self) -> None:
        category_actions = dict(self.category_actions)
        rule_actions = dict(self.rule_actions)
        if any(
            not isinstance(key, Category) or not isinstance(action, Action)
            for key, action in category_actions.items()
        ):
            raise TypeError("category actions must map Category to Action")
        if any(
            not isinstance(key, str) or not isinstance(action, Action)
            for key, action in rule_actions.items()
        ):
            raise TypeError("rule actions must map rule identifiers to Action")
        threshold = self.review_threshold
        if threshold is not None and (
            type(threshold) is not int or not 1 <= threshold <= 100
        ):
            raise ValueError("review threshold must be an integer from 1 to 100")
        if not isinstance(self.failure_mode, FailureMode):
            raise TypeError("failure mode must be a FailureMode")
        object.__setattr__(
            self, "category_actions", MappingProxyType(_DEFAULT_ACTIONS | category_actions)
        )
        object.__setattr__(
            self, "rule_actions", MappingProxyType({_MODEL_PROMPT_RULE: Action.REVIEW} | rule_actions)
        )

    def enforce(
        self,
        text: str,
        findings: tuple[Finding, ...],
        risk_score: int,
        issues: tuple[ScanIssue, ...],
        *,
        release_end: int | None = None,
    ) -> tuple[Action, str | None]:
        """Enforce all findings and optionally release only a prefix of the text."""
        if ScanIssue.INPUT_TOO_LARGE in issues or (
            issues and self.failure_mode is FailureMode.CLOSED
        ):
            return Action.BLOCK, None

        actions = {Action.ALLOW}
        redactions: list[Finding] = []
        for finding in findings:
            action = self.rule_actions.get(
                finding.rule_id, self.category_actions[finding.category]
            )
            actions.add(action)
            if action is Action.REDACT:
                redactions.append(finding)
        if (
            self.review_threshold is not None
            and risk_score >= self.review_threshold
        ):
            actions.add(Action.REVIEW)

        decision = next(action for action in _PRECEDENCE if action in actions)
        if decision in (Action.BLOCK, Action.REVIEW):
            return decision, None
        release_text = text[:release_end]
        if decision is Action.REDACT:
            parts = []
            cursor = 0
            for start, end, _ in _overlap_groups(redactions):
                if start >= len(release_text):
                    break
                parts.extend((release_text[cursor:start], _REDACTION))
                cursor = min(end, len(release_text))
            parts.append(release_text[cursor:])
            return decision, "".join(parts)
        return decision, release_text
