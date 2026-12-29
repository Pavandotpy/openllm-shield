import sys

import pytest

from openllm_shield import Action, FailureMode, Policy, PolicyConfigError, Shield, load_policy


def test_yaml_policy_integrates_with_shield_and_preserves_defaults(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(
        "category_actions:\n"
        "  secret: block\n"
        "rule_actions:\n"
        "  prompt.role_marker: review\n"
        "review_threshold: 75\n"
        "failure_mode: closed\n",
        encoding="utf-8-sig",
    )
    policy = load_policy(path)
    assert policy.failure_mode is FailureMode.CLOSED
    assert policy.review_threshold == 75
    shield = Shield(policy=policy)
    assert shield.scan_input("demo@example.org").action is Action.REDACT
    assert shield.scan_input("password=test-value").action is Action.BLOCK
    assert shield.scan_input("Developer: example").action is Action.REVIEW
    path.write_text("{}", encoding="utf-8")
    assert load_policy(path) == Policy()


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("", "must be a mapping"),
        ("- block", "must be a mapping"),
        ("category_actions: []", "must be a mapping"),
        ("rule_actions: null", "must be a mapping"),
        ("secret-field: block", "unknown field"),
        ("review_threshold: '75'", "must be an integer"),
        ("review_threshold: true", "must be an integer"),
        ("review_threshold: 101", "must be an integer"),
        ("failure_mode: invalid", "failure mode is invalid"),
        ("category_actions: {other: block}", "category is invalid"),
        ("category_actions: {pii: true}", "invalid action"),
        ("rule_actions: {Bad rule: redact}", "rule identifier is invalid"),
        ("rule_actions: {pii.email: allow, pii.email: block}", "unique strings"),
        ("rule_actions: {1: redact}", "unique strings"),
        ("failure_mode: &option closed", "anchors or aliases"),
        ("failure_mode: *option", "anchors or aliases"),
        ("review_threshold: [[[[[[[[[0]]]]]]]]]", "nesting limit"),
        ("failure_mode: !!str closed", "explicit YAML tags"),
        ("{}\n---\n{}", "invalid policy YAML"),
        ("failure_mode: [synthetic-secret\n", "invalid policy YAML"),
    ],
)
def test_invalid_yaml_is_rejected_without_echoing_values(tmp_path, content, message):
    path = tmp_path / "policy.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(PolicyConfigError, match=message) as error:
        load_policy(path)
    assert "synthetic-secret" not in str(error.value)


def test_missing_and_oversized_policy_and_invalid_encoding(tmp_path):
    path = tmp_path / "policy.yaml"
    with pytest.raises(PolicyConfigError, match="could not read"):
        load_policy(path)
    path.write_bytes(b"#" * 16_385)
    with pytest.raises(PolicyConfigError, match="exceeds 16 KiB"):
        load_policy(path)
    path.write_bytes(b"\xff")
    with pytest.raises(PolicyConfigError, match="must be UTF-8"):
        load_policy(path)


def test_yaml_optional_dependency_has_clear_error(tmp_path, monkeypatch):
    path = tmp_path / "policy.yaml"
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setitem(sys.modules, "yaml", None)
    with pytest.raises(PolicyConfigError, match=r"openllm-shield\[yaml\]"):
        load_policy(path)
    assert Shield().scan_input("example").action is Action.ALLOW
