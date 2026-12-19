# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Regenerate the packaged wire projection from the checked-in ND OpenAPI snapshots."""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / ".agents/skills/nd-fabric-release-audit/scripts"))
from audit_contract import FAMILY_TARGETS, OpenAPIResolver, effectively_read_only  # noqa: E402


def branch(schema, component):
    """Select the standalone fabric from the endpoint's category discriminator."""
    return next(member for member in schema["oneOf"] if member["$ref"] == f"#/components/schemas/{component}")


def paths(schema, path=""):
    """Yield property direction and structural shape without copying schema defaults."""
    if path and effectively_read_only(schema):
        yield path, "read_only"
        return

    if path:
        kinds = {node.get("type") for node in (schema, *schema.get("_alternatives", ()))}
        kinds.discard(None)
        shapes = {"scalar" for kind in kinds - {"object", "array"}}
        if "object" in kinds or schema.get("properties"):
            shapes.add("object")
        if "array" in kinds or schema.get("items"):
            shapes.add("array")
        if schema.get("nullable"):
            shapes.add("null")
        if not shapes:
            raise ValueError(f"Unresolved shape for {path}")
        if schema.get("writeOnly"):
            shapes.add("write_only")
        yield path, "|".join(sorted(shapes))

    for name, child in schema.get("properties", {}).items():
        yield from paths(child, f"{path}.{name}" if path else name)
    if schema.get("items"):
        yield from paths(schema["items"], f"{path}[]")


def literal_tuple_of_strings(values):
    return "(" + ", ".join(json.dumps(value) for value in values) + ("," if len(values) == 1 else "") + ")"


def main():
    """Write grouped rules for the two supported product releases."""
    families = tuple(f["management_schema"] for f in FAMILY_TARGETS if f["root_schema"] == "fabric")
    versions = ("4.2.1", "4.3.1")
    variants = [(release, family) for release in versions for family in families]
    fields = defaultdict(list)
    required = {}
    for release in versions:
        source = ROOT / f"docs/openapi/{release}/manage.json"
        spec = json.loads(source.read_text(encoding="utf-8"))
        operation = spec["paths"]["/fabrics/{fabricName}"]
        get_schema = operation["get"]["responses"]["200"]["content"]["application/json"]["schema"]
        put_schema = operation["put"]["requestBody"]["content"]["application/json"]["schema"]
        for family in families:
            resolver = OpenAPIResolver(spec, family)
            current = resolver.resolve(branch(get_schema, "fabric"))
            writable = resolver.resolve(branch(resolver.pointer(put_schema["$ref"]), "fabric"))
            applicable = (release, family)
            put_fields = dict(paths(writable))
            for path, shape in paths(current):
                if path not in put_fields:
                    put_fields[path] = "read_only"
            for path, shape in put_fields.items():
                fields[path, shape].append(variants.index(applicable))
            required[applicable] = tuple(sorted(writable["properties"]["management"]["required"]))

    groups = defaultdict(list)
    for (path, shape), indices in sorted(fields.items()):
        groups[tuple(indices), shape].append(path)

    lines = [
        "# Copyright: (c) 2026, Cisco and/or its affiliates.",
        "# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)",
        "",
        '"""Fabric PUT path membership derived from the release OpenAPI snapshots.',
        "",
        "Regenerate with tests/unit/module_utils/models/generate_settings_write_contract.py.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "VARIANTS = (",
        *(f'    ("{release}", "{family}"),' for release, family in variants),
        ")",
        "",
        "MANAGEMENT_REQUIRED = {",
        *(f"    {literal_tuple_of_strings(variant)}: {literal_tuple_of_strings(names)}," for variant, names in required.items()),
        "}",
        "",
        "# Each group contains the applicable VARIANTS indices, a shape, and the wire paths.",
        "PATH_GROUPS = (",
    ]
    for (indices, shape), names in sorted(groups.items()):
        lines.extend(("    (", f"        {indices!r},", f'        "{shape}",'))
        if len(names) == 1:
            lines.append(f"        {literal_tuple_of_strings(names)},")
        else:
            lines.extend(("        (", *(f'            "{name}",' for name in names), "        ),"))
        lines.append("    ),")
    lines.extend((")", ""))
    destination = ROOT / "plugins/module_utils/models/manage_fabric/settings_write_contract_data.py"
    destination.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
