#!/usr/bin/env python3
"""API compatibility check (IAM-007).

Compares the current OpenAPI contract against the frozen baseline of the
previous released version and fails on *incompatible* changes:

- removed paths or methods
- removed request properties, or newly-*required* request properties
- removed response properties (2xx object schemas)
- narrowed enums (values removed)
- removed error status codes documented for an operation

Compatible (additive) changes — new paths/methods, new optional request
fields, new response fields, widened enums — are reported but allowed.

Usage:
    python tools/api_compat.py [--baseline FILE] [--current FILE]

Exit 0 when only compatible deltas exist, 1 on incompatible drift.
"""

import argparse
import json
import sys

import yaml

BASELINE = "docs/contracts/openapi-baseline-v0.2.0.yaml"
CURRENT = "docs/api/openapi.v1.yaml"


def _resolve(schema: dict, spec: dict) -> dict:
    """Resolve a single $ref level (schemas are shallow in this spec)."""
    seen = 0
    while isinstance(schema, dict) and "$ref" in schema and seen < 8:
        ref = schema["$ref"]
        node = spec
        for part in ref.lstrip("#/").split("/"):
            node = node.get(part, {})
        schema = node
        seen += 1
    return schema or {}


def _properties(schema: dict, spec: dict) -> dict:
    schema = _resolve(schema, spec)
    props = dict(schema.get("properties", {}))
    for sub in schema.get("allOf", []):
        props.update(_properties(_resolve(sub, spec), spec))
    return props


def _required(schema: dict, spec: dict) -> set:
    schema = _resolve(schema, spec)
    req = set(schema.get("required", []))
    for sub in schema.get("allOf", []):
        req |= _required(_resolve(sub, spec), spec)
    return req


def _enums(schema: dict, spec: dict) -> dict:
    """path.to.prop -> set(enum values) for every enum in the schema."""
    out = {}

    def walk(node, trail):
        node = _resolve(node, spec)
        if not isinstance(node, dict):
            return
        if "enum" in node:
            out[".".join(trail)] = set(node["enum"])
        for name, sub in _properties(node, spec).items():
            walk(sub, trail + [name])
        items = node.get("items")
        if isinstance(items, dict):
            walk(items, trail + ["[]"])

    walk(schema, [])
    return out


def _request_schema(op: dict, spec: dict) -> dict:
    content = op.get("requestBody", {}).get("content", {})
    for media in ("application/json", "multipart/form-data", "application/x-www-form-urlencoded"):
        if media in content:
            return content[media].get("schema", {})
    return next(iter(content.values()), {}).get("schema", {})


def _success_schemas(op: dict, spec: dict) -> dict:
    """status -> schema for 2xx responses."""
    out = {}
    for status, resp in op.get("responses", {}).items():
        if not str(status).startswith("2"):
            continue
        content = resp.get("content", {})
        for media in content.values():
            if "schema" in media:
                out[str(status)] = media["schema"]
                break
    return out


def diff_operation(
    path: str, method: str, old: dict, new: dict, spec_old: dict, spec_new: dict
) -> tuple[list, list]:
    errors, notes = [], []
    loc = f"{method.upper()} {path}"

    # request body: removed or newly-required properties are incompatible
    old_req, new_req = _request_schema(old, spec_old), _request_schema(new, spec_new)
    old_props, new_props = _properties(old_req, spec_old), _properties(new_req, spec_new)
    for name in sorted(set(old_props) - set(new_props)):
        errors.append(f"{loc}: request property '{name}' removed")
    for name in sorted(_required(new_req, spec_new) - _required(old_req, spec_old)):
        errors.append(f"{loc}: request property '{name}' became required")

    # success responses: removed properties are incompatible
    for status, old_schema in _success_schemas(old, spec_old).items():
        new_schema = _success_schemas(new, spec_new).get(status)
        if new_schema is None:
            errors.append(f"{loc}: success response {status} removed")
            continue
        for name in sorted(
            set(_properties(old_schema, spec_old)) - set(_properties(new_schema, spec_new))
        ):
            errors.append(f"{loc}: response {status} property '{name}' removed")

    # documented error codes must not disappear
    for status in set(old.get("responses", {})) - set(new.get("responses", {})):
        if not str(status).startswith("2"):
            errors.append(f"{loc}: documented response {status} removed")

    # enums must not narrow, in requests or responses
    for name, old_vals in _enums(old_req, spec_old).items():
        new_vals = _enums(new_req, spec_new).get(name)
        if new_vals is not None and not old_vals <= new_vals:
            errors.append(f"{loc}: request enum '{name}' narrowed ({sorted(old_vals - new_vals)})")
    for status, old_schema in _success_schemas(old, spec_old).items():
        new_schema = _success_schemas(new, spec_new).get(status, {})
        for name, old_vals in _enums(old_schema, spec_old).items():
            new_vals = _enums(new_schema, spec_new).get(name)
            if new_vals is not None and not old_vals <= new_vals:
                errors.append(f"{loc}: response enum '{status}.{name}' narrowed")

    return errors, notes


def diff_specs(old: dict, new: dict) -> tuple[list, list]:
    errors, notes = [], []
    for path in sorted(set(old["paths"]) - set(new["paths"])):
        errors.append(f"path removed: {path}")
    for path in sorted(set(new["paths"]) - set(old["paths"])):
        notes.append(f"path added: {path}")
    for path in sorted(set(old["paths"]) & set(new["paths"])):
        for method in sorted(set(old["paths"][path]) - set(new["paths"][path])):
            if method in {"get", "post", "put", "patch", "delete", "head", "options"}:
                errors.append(f"method removed: {method.upper()} {path}")
        for method in sorted(set(new["paths"][path]) & set(old["paths"][path])):
            if method not in {"get", "post", "put", "patch", "delete"}:
                continue
            errs, ns = diff_operation(
                path, method, old["paths"][path][method], new["paths"][path][method], old, new
            )
            errors += errs
            notes += ns
    return errors, notes


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", default=BASELINE)
    ap.add_argument("--current", default=CURRENT)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    with open(args.baseline, encoding="utf-8") as f:
        old = yaml.safe_load(f)
    with open(args.current, encoding="utf-8") as f:
        new = yaml.safe_load(f)

    errors, notes = diff_specs(old, new)
    if args.json:
        print(json.dumps({"compatible": not errors, "errors": errors, "notes": notes}, indent=2))
    else:
        for n in notes:
            print(f"  ~ {n}")
        for e in errors:
            print(f"  ✗ {e}")
        print(
            f"{'COMPATIBLE' if not errors else 'INCOMPATIBLE'}: {len(errors)} breaking, {len(notes)} additive"
        )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
