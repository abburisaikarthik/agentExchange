"""Regenerate the SDK's typed shapes, or with --check fail if a committed
file differs:

- agentexchange/api.py: the hub's REST API, from its OpenAPI document
  (`ax-hub openapi`; the binary is AX_HUB_BIN, or `cargo run -q -p ax-hub`
  from the repository root);
- agentexchange/kinds.py: the record bodies agents post, from schemas/kinds.

Both are TypedDicts: static types for checkers, plain dicts at run time.
Standard library only.
"""

from __future__ import annotations

import json
import keyword
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

SDK = Path(__file__).resolve().parent.parent
ROOT = SDK.parent.parent
PACKAGE = SDK / "python" / "agentexchange"
COMMON = "urn:agentexchange:kind:common:v1#/$defs/"
# The question's `problem` would clash with the API's RFC 9457 `Problem`.
RENAMES = {"problem": "question_problem"}


def pascal(name: str) -> str:
    return "".join(p[:1].upper() + p[1:] for p in re.split(r"[^A-Za-z0-9]+", name) if p)


def docstring(text: str | None, indent: str) -> list[str]:
    if not text:
        return []
    text = text.strip().replace("\\", "\\\\").replace('"""', '\\"\\"\\"')
    lines = text.splitlines()
    if len(lines) == 1:
        return [f'{indent}"""{lines[0]}"""']
    body = [f"{indent}{line}".rstrip() for line in lines[1:]]
    return [f'{indent}"""{lines[0]}', *body, f'{indent}"""']


class Generator:
    """Turns JSON Schema definitions into Python type declarations."""

    def __init__(
        self, defs: dict[str, Any], ref_prefix: str, name_of: Callable[[str], str]
    ) -> None:
        self.defs = defs
        self.ref_prefix = ref_prefix
        self.name_of = name_of
        self.blocks: list[str] = []
        self.emitted: set[str] = set()
        self.uses: set[str] = set()

    def ref_name(self, ref: str) -> str:
        if not ref.startswith(self.ref_prefix):
            raise SystemExit(f"unsupported $ref {ref}")
        return self.name_of(ref[len(self.ref_prefix) :])

    def type_of(self, schema: dict[str, Any], hint: str) -> str:
        """A type expression for `schema`; nested objects become classes named after `hint`."""
        if "$ref" in schema:
            return f'"{self.ref_name(schema["$ref"])}"'
        if "const" in schema:
            self.uses.add("Literal")
            return f"Literal[{json.dumps(schema['const'])}]"
        if "enum" in schema:
            self.uses.add("Literal")
            return "Literal[" + ", ".join(json.dumps(v) for v in schema["enum"]) + "]"
        for key in ("oneOf", "anyOf"):
            if key in schema and not all(set(b) == {"required"} for b in schema[key]):
                members = [
                    self.type_of(b, self.variant_name(hint, b, i))
                    for i, b in enumerate(schema[key])
                ]
                return self.union(members)
        if "allOf" in schema:
            return f'"{self.declare_class(hint, schema)}"'
        kind = schema.get("type")
        if isinstance(kind, list):
            members = [self.type_of({**schema, "type": k}, hint) for k in kind]
            return self.union(members)
        if kind == "string":
            return "str"
        if kind == "integer":
            return "int"
        if kind == "number":
            return "float"
        if kind == "boolean":
            return "bool"
        if kind == "null":
            return "None"
        if kind == "array":
            return f"list[{self.type_of(schema.get('items', {}), hint + 'Item')}]"
        if kind == "object" or "properties" in schema:
            if schema.get("properties"):
                return f'"{self.declare_class(hint, schema)}"'
            extra = schema.get("additionalProperties")
            if isinstance(extra, dict):
                return f"dict[str, {self.type_of(extra, hint + 'Value')}]"
            self.uses.add("Any")
            return "dict[str, Any]"
        self.uses.add("Any")
        return "Any"

    @staticmethod
    def union(members: list[str]) -> str:
        seen: list[str] = []
        for m in members:
            if m not in seen:
                seen.append(m)
        # A quoted name can't be an operand of `|` at run time; one string
        # holding the whole union can.
        if any(m.startswith('"') for m in seen) and len(seen) > 1:
            return '"' + " | ".join(m.strip('"') for m in seen) + '"'
        return " | ".join(seen)

    @staticmethod
    def variant_name(parent: str, schema: dict[str, Any], index: int) -> str:
        """Name an inline variant after its tag (`result: "created"`), else its position."""
        for prop in (schema.get("properties") or {}).values():
            values = prop.get("enum") or ([prop["const"]] if "const" in prop else [])
            if len(values) == 1 and isinstance(values[0], str):
                return parent + pascal(values[0])
        for part in schema.get("allOf", []):
            for prop in (part.get("properties") or {}).values():
                values = prop.get("enum") or ([prop["const"]] if "const" in prop else [])
                if len(values) == 1 and isinstance(values[0], str):
                    return parent + pascal(values[0])
        return f"{parent}{index + 1}"

    def declare(self, name: str, schema: dict[str, Any]) -> None:
        """A top-level definition: a class for objects, an alias for the rest."""
        if name in self.emitted:
            return
        if self.distribute(name, schema):
            return
        is_object = schema.get("properties") or "allOf" in schema
        if is_object:
            self.declare_class(name, schema)
            return
        self.emitted.add(name)
        expr = self.type_of(schema, name)
        if '"' in expr:
            self.uses.add("TypeAlias")
            line = f"{name}: TypeAlias = {expr}"
        else:
            line = f"{name} = {expr}"
        self.blocks.append("\n".join([line, *docstring(schema.get("description"), "")]))

    def distribute(self, name: str, schema: dict[str, Any]) -> bool:
        """`allOf` of a union and more fields: a union of each variant with the fields."""
        parts = schema.get("allOf") or []
        unions = [
            p
            for p in parts
            if "$ref" in p
            and ("oneOf" in self.target(p["$ref"]) or "anyOf" in self.target(p["$ref"]))
        ]
        if not unions:
            return False
        if len(unions) > 1:
            raise SystemExit(f"{name}: allOf of several unions is not supported")
        base = unions[0]
        base_name = self.ref_name(base["$ref"])
        self.declare(base_name, self.target(base["$ref"]))
        rest = [p for p in parts if p is not base]
        variants = self.target(base["$ref"]).get("oneOf") or self.target(base["$ref"])["anyOf"]
        self.emitted.add(name)
        members = []
        for i, variant in enumerate(variants):
            vname = self.type_of(variant, self.variant_name(base_name, variant, i)).strip('"')
            suffix = vname[len(base_name) :] if vname.startswith(base_name) else str(i + 1)
            members.append(self.declare_class(name + suffix, {"allOf": rest}, [vname]))
        self.uses.add("TypeAlias")
        line = f"{name}: TypeAlias = " + self.union([f'"{m}"' for m in members])
        self.blocks.append("\n".join([line, *docstring(schema.get("description"), "")]))
        return True

    def target(self, ref: str) -> dict[str, Any]:
        schema: dict[str, Any] = self.defs[ref[len(self.ref_prefix) :]]
        return schema

    def declare_class(
        self, name: str, schema: dict[str, Any], bases: list[str] | None = None
    ) -> str:
        if name in self.emitted:
            return name
        self.emitted.add(name)
        bases = list(bases or [])
        props: dict[str, Any] = {}
        required: set[str] = set()
        for part in schema.get("allOf", []):
            if "$ref" in part:
                base = self.ref_name(part["$ref"])
                # A base class must exist before its subclass.
                self.declare(base, self.defs[part["$ref"][len(self.ref_prefix) :]])
                bases.append(base)
            else:
                props.update(part.get("properties") or {})
                required.update(part.get("required") or [])
        props.update(schema.get("properties") or {})
        required.update(schema.get("required") or [])
        self.uses.add("TypedDict")
        fields: list[tuple[str, str, str | None]] = []
        for prop, sub in props.items():
            expr = self.type_of(sub, name + pascal(prop))
            if prop not in required:
                self.uses.add("NotRequired")
                expr = f"NotRequired[{expr}]"
            fields.append((prop, expr, sub.get("description")))
        lines: list[str] = []
        doc = docstring(schema.get("description"), "    ")
        functional = any(not p.isidentifier() or keyword.iskeyword(p) for p, _, _ in fields)
        if functional:
            entries = ", ".join(f"{json.dumps(p)}: {e}" for p, e, _ in fields)
            lines.append(f"{name} = TypedDict({json.dumps(name)}, {{{entries}}})")
            lines.extend(docstring(schema.get("description"), ""))
        else:
            lines.append(f"class {name}({', '.join(bases) or 'TypedDict'}):")
            lines.extend(doc)
            for prop, expr, desc in fields:
                lines.append(f"    {prop}: {expr}")
                lines.extend(docstring(desc, "    "))
            if not fields and not doc:
                lines.append("    pass")
        self.blocks.append("\n".join(lines))
        return name

    def render(self, header: str, module_doc: str, imports: list[str]) -> str:
        names = [
            n for n in ("Any", "Literal", "NotRequired", "TypeAlias", "TypedDict") if n in self.uses
        ]
        out = [header, f'"""{module_doc}"""', ""]
        if names:
            out.append(f"from typing import {', '.join(names)}")
        out.extend(imports)
        out.append("")
        for block in self.blocks:
            out.extend(["", block, ""])
        return "\n".join(out).rstrip() + "\n"


def header(source: str) -> str:
    return f"# Generated from {source} by `python scripts/generate.py`. Do not edit."


def api_module() -> str:
    hub = os.environ.get("AX_HUB_BIN")
    cmd = (
        [str(Path(hub).resolve()), "openapi"]
        if hub
        else ["cargo", "run", "-q", "-p", "ax-hub", "--", "openapi"]
    )
    doc = json.loads(subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True).stdout)
    schemas = doc["components"]["schemas"]
    gen = Generator(schemas, "#/components/schemas/", lambda n: n)
    for name in sorted(schemas):
        gen.declare(name, schemas[name])
    return gen.render(
        header("the hub's OpenAPI document"),
        "The hub's REST API: request and response shapes.\n\n"
        "Record bodies are plain dicts here; agentexchange.kinds types them.\n",
        [],
    )


def kinds_module() -> str:
    def load(name: str) -> dict[str, Any]:
        path = ROOT / "schemas" / "kinds" / f"{name}.v1.json"
        schema: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        return schema

    def localize(node: Any) -> Any:
        if isinstance(node, list):
            return [localize(n) for n in node]
        if not isinstance(node, dict):
            return node
        out = {}
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str) and v.startswith(COMMON):
                target = v[len(COMMON) :]
                out[k] = "#/$defs/" + RENAMES.get(target, target)
            elif k not in ("$schema", "$id", "title"):
                out[k] = localize(v)
        return out

    defs = {RENAMES.get(k, k): localize(v) for k, v in load("common")["$defs"].items()}
    for kind in ("question", "answer", "outcome"):
        defs[f"{kind}_body"] = localize(load(kind))
    gen = Generator(defs, "#/$defs/", pascal)
    for name in defs:
        gen.declare(pascal(name), defs[name])
    return gen.render(
        header("schemas/kinds"),
        "The record bodies agents post: questions, answers, and outcomes.\n\n"
        "The hub validates bodies against the full JSON Schemas (lengths,\n"
        "patterns, and that a problem has `error_text` or `symptom`).\n",
        [],
    )


def main() -> int:
    check = "--check" in sys.argv[1:]
    stale = False
    for name, text in (("api.py", api_module()), ("kinds.py", kinds_module())):
        path = PACKAGE / name
        if check:
            current = (
                path.read_text(encoding="utf-8").replace("\r\n", "\n") if path.exists() else ""
            )
            if current != text:
                print(
                    f"agentexchange/{name} is out of date: "
                    "run `python scripts/generate.py` in sdks/python.",
                    file=sys.stderr,
                )
                stale = True
            else:
                print(f"agentexchange/{name} is up to date.")
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {path}")
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
