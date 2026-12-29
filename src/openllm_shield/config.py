"""Load an optional YAML release policy without importing plugins."""

from __future__ import annotations

from os import PathLike

from .exceptions import PolicyConfigError
from .models import _RULE_IDENTIFIER, Action, Category
from .policies.engine import FailureMode, Policy

_MAX_POLICY_BYTES = 16_384
_POLICY_FIELDS = {
    "category_actions", "rule_actions", "review_threshold", "failure_mode"
}


def load_policy(path: str | PathLike[str]) -> Policy:
    """Read one bounded UTF-8 YAML document and validate its policy fields."""
    try:
        with open(path, "rb") as source:
            content = source.read(_MAX_POLICY_BYTES + 1)
    except OSError:
        raise PolicyConfigError("could not read policy file") from None
    if len(content) > _MAX_POLICY_BYTES:
        raise PolicyConfigError("policy file exceeds 16 KiB")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeError:
        raise PolicyConfigError("policy file must be UTF-8") from None

    data = _parse_mapping(text)
    if data.keys() - _POLICY_FIELDS:
        raise PolicyConfigError("policy contains an unknown field")

    category_actions: dict[Category, Action] = {}
    rule_actions: dict[str, Action] = {}
    for name, action in _parse_actions(data, "category_actions").items():
        try:
            category_actions[Category(name)] = action
        except ValueError:
            raise PolicyConfigError("policy category is invalid") from None
    for name, action in _parse_actions(data, "rule_actions").items():
        if not _RULE_IDENTIFIER.fullmatch(name):
            raise PolicyConfigError("policy rule identifier is invalid")
        rule_actions[name] = action

    try:
        failure_mode = FailureMode(data.get("failure_mode", FailureMode.CLOSED))
    except ValueError:
        raise PolicyConfigError("policy failure mode is invalid") from None
    threshold = data.get("review_threshold")
    if threshold is not None and (type(threshold) is not int or not 1 <= threshold <= 100):
        raise PolicyConfigError("policy review threshold must be an integer from 1 to 100")
    return Policy(
        category_actions=category_actions,
        rule_actions=rule_actions,
        review_threshold=threshold,
        failure_mode=failure_mode,
    )


def _parse_actions(data: dict[str, object], field: str) -> dict[str, Action]:
    mapping = data.get(field, {})
    if not isinstance(mapping, dict):
        raise PolicyConfigError(f"policy {field} must be a mapping")
    try:
        return {key: Action(value) for key, value in mapping.items()}
    except ValueError:
        raise PolicyConfigError(f"policy {field} contains an invalid action") from None


def _parse_mapping(text: str) -> dict[str, object]:
    try:
        import yaml
    except ImportError:
        raise PolicyConfigError("YAML support requires the openllm-shield[yaml] extra") from None

    class PolicyLoader(yaml.SafeLoader):
        depth = 0

        def compose_node(
            self, parent: yaml.Node | None, index: object
        ) -> yaml.Node:
            event = self.peek_event()
            if getattr(event, "anchor", None):
                raise PolicyConfigError("policy does not support YAML anchors or aliases")
            if getattr(event, "tag", None) is not None:
                raise PolicyConfigError("policy does not support explicit YAML tags")
            if self.depth >= 8:
                raise PolicyConfigError("policy exceeds the YAML nesting limit")
            self.depth += 1
            try:
                return super().compose_node(parent, index)
            finally:
                self.depth -= 1

        def construct_mapping(
            self, node: yaml.MappingNode, deep: bool = False
        ) -> dict[str, object]:
            mapping: dict[str, object] = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                if not isinstance(key, str) or key in mapping:
                    raise PolicyConfigError("policy mapping keys must be unique strings")
                mapping[key] = self.construct_object(value_node, deep=deep)
            return mapping

    try:
        data = yaml.load(text, Loader=PolicyLoader)
    except PolicyConfigError:
        raise
    except (yaml.YAMLError, ValueError, TypeError, OverflowError) as error:
        mark = getattr(error, "problem_mark", None)
        location = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise PolicyConfigError(f"invalid policy YAML{location}") from None
    if not isinstance(data, dict):
        raise PolicyConfigError("policy document must be a mapping")
    return data
