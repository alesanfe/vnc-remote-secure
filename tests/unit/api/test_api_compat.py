"""IAM-007 — API compatibility gate vs the previous release baseline.

The committed baseline (docs/contracts/openapi-baseline-v0.2.0.yaml) is
the frozen contract of the last released version. The check fails on
incompatible drift (removed paths/methods/properties, narrowed enums)
and passes on additive changes.
"""

import copy
import os
import subprocess
import sys

import yaml

REPO = os.path.join(os.path.dirname(__file__), "..", "..", "..")
TOOL = os.path.join(REPO, "tools", "api_compat.py")
BASELINE = os.path.join(REPO, "docs", "contracts", "openapi-baseline-v0.2.0.yaml")
CURRENT = os.path.join(REPO, "docs", "api", "openapi.v1.yaml")


def _load(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _diff(tmp_current):
    sys.path.insert(0, os.path.join(REPO, "tools"))
    import api_compat  # noqa: E402

    old = _load(BASELINE)
    new = _load(tmp_current)
    return api_compat.diff_specs(old, new)


class TestApiCompatibility:
    def test_current_spec_is_compatible_with_baseline(self):
        """The committed spec must not break the last released contract."""
        result = subprocess.run([sys.executable, TOOL], capture_output=True, text=True, cwd=REPO)
        assert result.returncode == 0, f"incompatible API drift:\n{result.stdout}"

    def test_removed_path_is_detected(self, tmp_path):
        new = _load(CURRENT)
        victim = sorted(new["paths"])[0]
        del new["paths"][victim]
        f = tmp_path / "spec.yaml"
        f.write_text(yaml.safe_dump(new))
        errors, _ = _diff(f)
        assert any(victim in e for e in errors)

    def test_removed_method_is_detected(self, tmp_path):
        new = _load(CURRENT)
        path = sorted(new["paths"])[0]
        method = sorted(new["paths"][path])[0]
        del new["paths"][path][method]
        f = tmp_path / "spec.yaml"
        f.write_text(yaml.safe_dump(new))
        errors, _ = _diff(f)
        assert any(method.upper() in e and path in e for e in errors)

    def test_newly_required_request_property_is_detected(self, tmp_path):
        new = _load(CURRENT)
        # find an operation with a request body and require a field that
        # never existed in the baseline — guaranteed incompatible
        hit = None
        for path, ops in new["paths"].items():
            for method, op in ops.items():
                content = op.get("requestBody", {}).get("content", {})
                schema = next((m["schema"] for m in content.values() if "schema" in m), None)
                if schema and "properties" in schema:
                    schema.setdefault("properties", {})["tampered-field"] = {"type": "string"}
                    schema["required"] = sorted(
                        set(schema.get("required", [])) | {"tampered-field"}
                    )
                    hit = path
                    break
            if hit:
                break
        assert hit, "no request body found to tamper"
        f = tmp_path / "spec.yaml"
        f.write_text(yaml.safe_dump(new))
        errors, _ = _diff(f)
        assert any("became required" in e for e in errors)

    def test_additive_change_is_allowed(self, tmp_path):
        new = _load(CURRENT)
        new["paths"]["/totally-new-endpoint"] = copy.deepcopy(new["paths"][sorted(new["paths"])[0]])
        f = tmp_path / "spec.yaml"
        f.write_text(yaml.safe_dump(new))
        errors, notes = _diff(f)
        assert errors == []
        assert any("/totally-new-endpoint" in n for n in notes)
