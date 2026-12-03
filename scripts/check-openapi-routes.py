#!/usr/bin/env python3
"""Check that every route registered in internal/api/server.go has a
matching method+path entry in api/openapi.yaml, and vice versa for
/api/v1 paths (stale openapi entries are drift too).

Also verifies that every local ``#/components/...`` $ref in the spec
resolves to a defined component, so a typo in a new schema name fails
here instead of shipping a broken contract.

Stdlib only, so it runs in CI with plain ``python3`` and locally with
no extra dependencies. Exit 0 when everything matches, 1 otherwise.

Usage:
    python3 scripts/check-openapi-routes.py
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER_GO = ROOT / "internal" / "api" / "server.go"
OPENAPI = ROOT / "api" / "openapi.yaml"

HTTP_METHODS = {"get", "put", "post", "delete", "patch"}

# gin: apiV1.GET("/pvpn/status", ...) and s.router.GET("/api/v1/health", ...)
ROUTE_RE = re.compile(
    r"(?:apiV1|s\.router)\.(GET|POST|PUT|DELETE|PATCH)\(\"([^\"]+)\""
)
# openapi path entry: two-space indent, e.g. `  /api/v1/pvpn/status:`
PATH_RE = re.compile(r"^  (/[^ :]+):\s*$")
# openapi method entry under a path: four-space indent, e.g. `    get:`
METHOD_RE = re.compile(r"^    (get|put|post|delete|patch):\s*$")
REF_RE = re.compile(r"\$ref:\s*\"#/components/([^\"#]+)\"")
COMPONENT_RE = re.compile(r"^  (schemas|responses|parameters|securitySchemes):\s*$")
COMPONENT_ITEM_RE = re.compile(r"^    ([A-Za-z0-9_.-]+):\s*$")


def gin_path_to_openapi(path: str) -> str:
    """Convert a gin path (``:action`` params) to its OpenAPI form (``{action}``)."""
    return re.sub(r":([A-Za-z_][A-Za-z0-9_]*)", r"{\1}", path)


def extract_server_routes() -> set[tuple[str, str]]:
    routes: set[tuple[str, str]] = set()
    for lineno, line in enumerate(SERVER_GO.read_text().splitlines(), 1):
        m = ROUTE_RE.search(line)
        if not m:
            continue
        method, path = m.group(1).lower(), m.group(2)
        if path.startswith("/api/v1"):
            full = path
        else:
            full = "/api/v1" + path
        routes.add((method, gin_path_to_openapi(full)))
    if not routes:
        print(f"ERROR: no routes found in {SERVER_GO}", file=sys.stderr)
        sys.exit(2)
    return routes


def parse_openapi() -> tuple[dict[str, set[str]], set[str], list[str]]:
    """Return (paths -> methods, defined components, errors)."""
    paths: dict[str, set[str]] = {}
    components: set[str] = set()
    errors: list[str] = []
    lines = OPENAPI.read_text().splitlines()
    section = None  # None | "paths" | "components" | "other"
    current_path = None
    current_component_group = None
    for lineno, line in enumerate(lines, 1):
        if re.match(r"^\S", line):
            if line.startswith("paths:"):
                section = "paths"
            elif line.startswith("components:"):
                section = "components"
            else:
                section = "other"
            current_path = None
            current_component_group = None
            continue
        if section == "paths":
            m = PATH_RE.match(line)
            if m:
                current_path = m.group(1)
                paths.setdefault(current_path, set())
                continue
            m = METHOD_RE.match(line)
            if m and current_path is not None:
                paths[current_path].add(m.group(1))
            elif re.match(r"^    \S", line):
                # A non-method key directly under a path (e.g. parameters
                # at path level) -- keep current_path for following methods.
                pass
        elif section == "components":
            m = COMPONENT_RE.match(line)
            if m:
                current_component_group = m.group(1)
                continue
            m = COMPONENT_ITEM_RE.match(line)
            if m and current_component_group:
                components.add(f"{current_component_group}/{m.group(1)}")
    # Resolve $refs.
    for lineno, line in enumerate(lines, 1):
        m = REF_RE.search(line)
        if m and m.group(1) not in components:
            errors.append(
                f"{OPENAPI.name}:{lineno}: unresolved $ref "
                f"#/components/{m.group(1)}"
            )
    return paths, components, errors


def main() -> int:
    server_routes = extract_server_routes()
    openapi_paths, _components, errors = parse_openapi()

    for method, path in sorted(server_routes):
        methods = openapi_paths.get(path)
        if methods is None:
            errors.append(f"missing path in openapi.yaml: {method.upper()} {path}")
        elif method not in methods:
            errors.append(
                f"missing method in openapi.yaml: {method.upper()} {path} "
                f"(path exists with: {', '.join(sorted(methods))})"
            )

    for path, methods in sorted(openapi_paths.items()):
        if not path.startswith("/api/v1"):
            continue
        for method in sorted(methods):
            if (method, path) not in server_routes:
                errors.append(
                    f"stale openapi entry with no server route: "
                    f"{method.upper()} {path}"
                )

    if errors:
        print("openapi route check FAILED:")
        for e in errors:
            print(f"  - {e}")
        return 1

    print(
        f"openapi route check OK: {len(server_routes)} server routes "
        f"all present in {OPENAPI.name} "
        f"({len(openapi_paths)} paths, all $refs resolve)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
