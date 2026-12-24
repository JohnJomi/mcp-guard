import hashlib
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft4Validator

SCHEMA = Path(__file__).parent / "sarif_schema" / "sarif-schema-2.1.0.json"
VALIDATOR = Draft4Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))


def problems(log: object) -> list[str]:
    return [error.message for error in VALIDATOR.iter_errors(log)]


def small_log() -> dict[str, Any]:
    result = {"ruleId": "code", "level": "error", "message": {"text": "m"}}
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "t"}}, "results": [result]}],
    }


def test_the_schema_is_the_unmodified_official_one() -> None:
    digest = hashlib.sha256(SCHEMA.read_bytes()).hexdigest()
    assert digest == "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
    assert digest in (SCHEMA.parent / "NOTICE.txt").read_text(encoding="utf-8")
    Draft4Validator.check_schema(VALIDATOR.schema)


def test_the_validator_accepts_a_good_log_and_rejects_broken_ones() -> None:
    assert problems(small_log()) == []
    changes: list[dict[str, Any]] = [
        {"level": "high"},
        {"message": {}},
        {"evidence": "e"},
        {"locations": [{"a": 1}]},
    ]
    for change in changes:
        log = small_log()
        log["runs"][0]["results"][0].update(change)
        assert problems(log), change
    for key in ("version", "runs"):
        log = small_log()
        del log[key]
        assert problems(log), key
    log = small_log()
    del log["runs"][0]["tool"]
    assert problems(log)
