"""Validate agentExchange kind schemas and their example records (M0 check)."""
import json
import pathlib
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

root = pathlib.Path(sys.argv[1])
kinds_dir = root / "schemas" / "kinds"
examples_dir = root / "schemas" / "examples"

schemas = {}
resources = []
for path in sorted(kinds_dir.glob("*.json")):
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)  # the schema itself is valid draft 2020-12
    schemas[path.stem] = schema
    resources.append((schema["$id"], Resource.from_contents(schema)))
registry = Registry().with_resources(resources)
print(f"schemas OK: {', '.join(schemas)}")

failures = 0
for expect_valid in (True, False):
    folder = examples_dir / ("valid" if expect_valid else "invalid")
    for path in sorted(folder.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        validator = Draft202012Validator(schemas[f"{doc['kind']}.v1"], registry=registry)
        errors = sorted(validator.iter_errors(doc["body"]), key=lambda e: list(e.path))
        ok = (not errors) == expect_valid
        failures += not ok
        status = "PASS" if ok else "FAIL"
        detail = "" if expect_valid else f" -> {len(errors)} error(s); first: {errors[0].message[:100] if errors else 'none'}"
        print(f"{status} {'valid  ' if expect_valid else 'invalid'} {path.name}{detail}")
        if expect_valid and errors:
            for e in errors:
                print(f"    {list(e.path)}: {e.message[:160]}")

sys.exit(1 if failures else 0)
