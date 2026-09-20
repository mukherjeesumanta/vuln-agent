"""
Snyk vulnerability parser — deterministic, no LLM.

Supports:
  • Snyk JSON export  (snyk test --json > vulnerabilities.json)
  • Snyk CSV export   (exported from the Snyk web UI or snyk-to-html)
  • npm audit JSON    (npm audit --json > audit.json)   ← bonus format

Schema handling strategy
────────────────────────
Snyk has changed its JSON schema several times. The parser uses a
"field probe" approach: it tries the known field names in priority order
and falls back gracefully rather than hard-failing on an unknown schema.

Missing fields are logged as warnings, not errors — a partial record is
more useful than a crash.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path
from typing import Optional

from vuln_agent.models.vulnerability import (
    DependencyType,
    Vulnerability,
)

logger = logging.getLogger(__name__)

# ── Field aliases for different Snyk export schemas ──────────────────────────
# Each tuple is tried in order; the first non-None value wins.

_FIELD_MAP: dict[str, list[str]] = {
    "vuln_id":           ["id", "ID", "vulnerabilityId", "issue_id"],
    "cve":               ["CVE", "cve", "identifiers.CVE", "cves"],
    "title":             ["title", "Title", "name", "description", "issue_title"],
    "package_name":      ["packageName", "package", "Package", "module_name", "name"],
    "installed_version": ["version", "installedVersion", "installed_version",
                          "Version", "installed"],
    "vulnerable_range":  ["semver.vulnerable", "vulnerableVersions",
                          "vulnerable_versions", "Vulnerable versions",
                          "vulnerable_range"],
    "fixed_version":     ["fixedIn", "fixed_in", "Fixed in", "fixedVersion",
                          "patches.version", "upgradePath"],
    "severity":          ["severity", "Severity", "cvssScore", "nvdSeverity",
                          "issue_severity"],
    "dependency_type":   ["type", "dependency_type", "isUpgradable"],
    "dependency_path":   ["from", "modulesPath", "dependency_path", "From"],
}


def _probe(record: dict, keys: list[str]) -> Optional[str]:
    """
    Try each key against the record. Supports dot-notation for nested keys
    (e.g. "identifiers.CVE").
    """
    for key in keys:
        if "." in key:
            parts = key.split(".", 1)
            sub = record.get(parts[0])
            if isinstance(sub, dict):
                val = sub.get(parts[1])
                if val is not None:
                    return _coerce_str(val)
        val = record.get(key)
        if val is not None:
            return _coerce_str(val)
    return None


def _coerce_str(v: object) -> Optional[str]:
    """Turn lists / dicts / booleans into something string-like."""
    if isinstance(v, list):
        return v[0] if v else None
    if isinstance(v, dict):
        return None          # don't stringify opaque dicts
    if isinstance(v, bool):
        return "transitive" if not v else "direct"   # isUpgradable heuristic
    return str(v).strip() or None


def _infer_dependency_type(record: dict) -> DependencyType:
    """
    Snyk JSON: 'from' is the dependency path array.
    len == 2  → root → package  → direct dependency
    len  > 2  → deeper chain    → transitive
    The 'type' or 'isUpgradable' fields are secondary signals.
    """
    dep_path_raw = record.get("from")
    if isinstance(dep_path_raw, list):
        return DependencyType.DIRECT if len(dep_path_raw) <= 2 else DependencyType.TRANSITIVE

    raw = _probe(record, _FIELD_MAP["dependency_type"])
    if raw in ("direct", "Direct"):
        return DependencyType.DIRECT
    if raw in ("transitive", "Transitive"):
        return DependencyType.TRANSITIVE
    return DependencyType.UNKNOWN


def _parse_dependency_path(record: dict) -> Optional[list[str]]:
    """
    Extract the dependency chain as a list of strings.
    Handles both array form (Snyk JSON) and string form (CSV).
    """
    raw = record.get("from") or record.get("modulesPath") or record.get("dependency_path")
    if raw is None:
        return None
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, str) and raw.strip():
        # CSV form: "app > express > body-parser > qs"
        return [s.strip() for s in raw.replace("→", ">").split(">")]
    return None


def _record_to_vulnerability(record: dict, source: str) -> Optional[Vulnerability]:
    """
    Convert a raw parsed record (dict) into a Vulnerability model.
    Returns None and logs a warning when essential fields are missing.
    """
    vuln_id = _probe(record, _FIELD_MAP["vuln_id"])
    package_name = _probe(record, _FIELD_MAP["package_name"])
    installed_version = _probe(record, _FIELD_MAP["installed_version"])

    # ── Essential fields ─────────────────────────────────────────────────────
    if not vuln_id:
        logger.warning("[%s] Skipping record with no vulnerability ID: %s", source, record)
        return None
    if not package_name:
        logger.warning("[%s] Skipping record %s — no package name", source, vuln_id)
        return None
    if not installed_version:
        logger.warning("[%s] %s has no installed version — defaulting to 'unknown'", source, vuln_id)
        installed_version = "unknown"

    severity_raw = _probe(record, _FIELD_MAP["severity"]) or "unknown"
    dep_type = _infer_dependency_type(record)
    dep_path = _parse_dependency_path(record)

    # ── Fixed version ─────────────────────────────────────────────────────────
    # upgradePath is an array in Snyk JSON: ["app@1.0.0", "lodash@4.17.21"]
    fixed_version = None
    upgrade_path = record.get("upgradePath") or record.get("fixedIn")
    if isinstance(upgrade_path, list) and len(upgrade_path) > 0:
        last = upgrade_path[-1]
        if isinstance(last, str) and "@" in last:
            fixed_version = last.split("@")[-1]
        elif isinstance(last, str):
            fixed_version = last
    elif isinstance(upgrade_path, str):
        fixed_version = upgrade_path
    else:
        fixed_version = _probe(record, _FIELD_MAP["fixed_version"])

    # ── CVE ───────────────────────────────────────────────────────────────────
    # _probe already coerces list values to their first element via _coerce_str,
    # so cve_raw is always a str or None here — no list check needed.
    cve_raw = _probe(record, _FIELD_MAP["cve"])

    return Vulnerability(
        vuln_id=vuln_id,
        cve=cve_raw,
        title=_probe(record, _FIELD_MAP["title"]),
        package_name=package_name,
        installed_version=installed_version,
        vulnerable_range=_probe(record, _FIELD_MAP["vulnerable_range"]),
        fixed_version=fixed_version,
        severity=Vulnerability.normalise_severity(severity_raw),
        dependency_type=Vulnerability.normalise_dependency_type(dep_type),
        dependency_path=dep_path,
        raw=record,
    )


# ── Public parser functions ───────────────────────────────────────────────────


def _read_file_text_safe(path: Path) -> str:
    """Read a text file with robust encoding detection (UTF-8, UTF-8-BOM, UTF-16, latin1)."""
    raw_bytes = path.read_bytes()
    for enc in ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-8", "latin-1"):
        try:
            return raw_bytes.decode(enc)
        except (UnicodeDecodeError, ValueError):
            continue
    return raw_bytes.decode("utf-8", errors="replace")


def _extract_snyk_safe_versions(data: dict) -> dict[str, str]:
    """
    Extract the package-level safe upgrade targets from the Snyk
    ``remediation.upgrade`` block.

    Snyk already computes the single version that resolves ALL
    vulnerabilities for a given package — e.g.:
      "remediation": {
        "upgrade": {
          "axios@0.21.3": { "upgradeTo": "axios@0.33.0", ... }
        }
      }

    Returns a dict keyed by *package name* (no version suffix):
      {"axios": "0.33.0", "lodash": "4.18.1", ...}
    """
    safe: dict[str, str] = {}
    remediation = data.get("remediation", {})
    upgrade_block = remediation.get("upgrade", {})
    for _pkg_at_ver, upgrade_info in upgrade_block.items():
        if not isinstance(upgrade_info, dict):
            continue
        upgrade_to = upgrade_info.get("upgradeTo", "")
        if "@" in upgrade_to:
            pkg_name, safe_version = upgrade_to.rsplit("@", 1)
            safe[pkg_name] = safe_version
    return safe


def parse_snyk_json(path: Path) -> tuple[list[Vulnerability], list[str], dict[str, str]]:
    """
    Parse a Snyk JSON export.

    Handles two common Snyk JSON shapes:
      Shape A: {"vulnerabilities": [...]}         ← snyk test --json
      Shape B: {"issues": {"vulnerabilities": [...]}}  ← Snyk monitor export
      Shape C: flat list [...]                    ← some CI integrations
      Shape D: npm audit JSON {"vulnerabilities": {pkg: {...}}}

    Returns (vulnerabilities, errors, safe_versions) where safe_versions is a
    dict mapping package name → the single Snyk-recommended upgrade version
    that resolves ALL known vulnerabilities for that package.
    """
    errors: list[str] = []
    vulnerabilities: list[Vulnerability] = []

    try:
        content = _read_file_text_safe(path)
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        return [], [f"JSON parse error: {exc}"], {}
    except OSError as exc:
        return [], [f"Cannot read file: {exc}"], {}

    records: list[dict] = []
    safe_versions: dict[str, str] = {}

    if isinstance(data, list):
        # Shape C — no remediation block available
        records = data

    elif isinstance(data, dict):
        # Shape A
        if "vulnerabilities" in data and isinstance(data["vulnerabilities"], list):
            records = data["vulnerabilities"]
            safe_versions = _extract_snyk_safe_versions(data)

        # Shape B
        elif "issues" in data and isinstance(data["issues"], dict):
            records = data["issues"].get("vulnerabilities", [])
            safe_versions = _extract_snyk_safe_versions(data)

        # npm audit JSON (Shape D) — different schema entirely
        elif "vulnerabilities" in data and isinstance(data["vulnerabilities"], dict):
            vulns, errs = _parse_npm_audit_json(data)
            return vulns, errs, {}

        # Snyk container or IaC exports sometimes wrap in "result"
        elif "result" in data and isinstance(data["result"], dict):
            inner = data["result"]
            records = inner.get("vulnerabilities", [])
            safe_versions = _extract_snyk_safe_versions(data)

        else:
            errors.append(
                "Unrecognised Snyk JSON schema. "
                "Expected 'vulnerabilities' array at root or under 'issues'. "
                f"Top-level keys found: {list(data.keys())}"
            )
            return [], errors, {}

    for record in records:
        vuln = _record_to_vulnerability(record, "snyk_json")
        if vuln:
            # Overwrite the per-vuln fixed_version with the package-level safe
            # upgrade target when available — this ensures the agent targets the
            # single version that resolves ALL vulnerabilities for the package,
            # not just the minimum fix for this one record.
            if vuln.package_name in safe_versions:
                vuln.fixed_version = safe_versions[vuln.package_name]
            vulnerabilities.append(vuln)

    return vulnerabilities, errors, safe_versions


def _parse_npm_audit_json(data: dict) -> tuple[list[Vulnerability], list[str]]:
    """
    Parse npm audit --json output.

    npm audit v7+ schema:
    {
      "vulnerabilities": {
        "lodash": {
          "name": "lodash",
          "severity": "high",
          "isDirect": false,
          "via": [...],
          "range": ">=0.0.0",
          "nodes": ["node_modules/lodash"],
          "fixAvailable": {...} | false
        }
      }
    }
    """
    vulns: list[Vulnerability] = []
    errors: list[str] = []
    vuln_map: dict = data.get("vulnerabilities", {})

    for pkg_name, pkg_data in vuln_map.items():
        severity = pkg_data.get("severity", "unknown")
        is_direct = pkg_data.get("isDirect", False)
        fix_available = pkg_data.get("fixAvailable")

        # "via" contains either strings (advisory IDs) or dicts with full details
        via = pkg_data.get("via", [])
        advisory_ids = []
        titles = []
        for v in via:
            if isinstance(v, dict):
                advisory_ids.append(str(v.get("source", v.get("url", "npm-audit"))))
                titles.append(v.get("title", ""))
            elif isinstance(v, str):
                advisory_ids.append(v)

        vuln_id = advisory_ids[0] if advisory_ids else f"npm-audit-{pkg_name}"
        fixed_version = None
        if isinstance(fix_available, dict):
            fixed_version = fix_available.get("version")

        installed_version = pkg_data.get("version", "unknown") or "unknown"
        # Note: npm audit JSON does not include the installed version in the package
        # advisory entry; "version" is only present for some lock-file formats.
        # nodes paths (e.g. "node_modules/lodash") don't encode a version, so we
        # leave installed_version as "unknown" when unavailable.

        vulns.append(
            Vulnerability(
                vuln_id=vuln_id,
                title=titles[0] if titles else None,
                package_name=pkg_name,
                installed_version=installed_version,
                vulnerable_range=pkg_data.get("range"),
                fixed_version=str(fixed_version) if fixed_version else None,
                severity=severity,
                dependency_type=DependencyType.DIRECT if is_direct else DependencyType.TRANSITIVE,
                raw=pkg_data,
            )
        )
    return vulns, errors


def parse_snyk_csv(path: Path) -> tuple[list[Vulnerability], list[str]]:
    """
    Parse a Snyk CSV export.

    Snyk CSV column names vary by export version. The parser uses the
    _FIELD_MAP aliases and is case-insensitive on headers.

    Typical Snyk CSV columns (2024 format):
      Vulnerability ID, Package name, Package version, Fixed in version,
      Exploit Maturity, Severity, CVE, CWE, Title, Issue type,
      Reachability, Introduced through
    """
    errors: list[str] = []
    vulnerabilities: list[Vulnerability] = []

    try:
        text = _read_file_text_safe(path)
    except OSError as exc:
        return [], [f"Cannot read CSV: {exc}"]

    reader = csv.DictReader(text.splitlines())

    if reader.fieldnames is None:
        return [], ["CSV file is empty or has no header row"]

    # Build a case-insensitive header normalisation map
    header_map = {h.strip().lower(): h.strip() for h in reader.fieldnames if h}

    # Add known CSV aliases directly
    _csv_aliases: dict[str, list[str]] = {
        "vuln_id":           ["vulnerability id", "snyk id", "id"],
        "cve":               ["cve"],
        "title":             ["title", "issue title", "vulnerability title"],
        "package_name":      ["package name", "module", "package"],
        "installed_version": ["current version", "installed version", "package version",
                              "version"],
        "vulnerable_range":  ["vulnerable versions", "affected versions"],
        "fixed_version":     ["fixed in version", "fixed in", "remediation"],
        "severity":          ["severity"],
        "dependency_type":   ["dependency type", "type"],
        "dependency_path":   ["introduced through", "path", "dependency path"],
    }

    def resolve(row: dict, field: str) -> Optional[str]:
        for alias in _csv_aliases.get(field, []):
            canonical = header_map.get(alias.lower())
            if canonical and canonical in row:
                val = row[canonical].strip()
                return val if val else None
        return None

    for row in reader:
        vuln_id = resolve(row, "vuln_id")
        package_name = resolve(row, "package_name")
        installed_version = resolve(row, "installed_version")

        if not vuln_id or not package_name:
            logger.debug("Skipping CSV row — missing ID or package: %s", row)
            continue
        if not installed_version:
            installed_version = "unknown"

        severity_raw = resolve(row, "severity") or "unknown"
        dep_type_raw = resolve(row, "dependency_type") or ""
        if "direct" in dep_type_raw.lower():
            dep_type = DependencyType.DIRECT
        elif "transitive" in dep_type_raw.lower() or "indirect" in dep_type_raw.lower():
            dep_type = DependencyType.TRANSITIVE
        else:
            dep_type = DependencyType.UNKNOWN

        dep_path_raw = resolve(row, "dependency_path")
        dep_path = None
        if dep_path_raw:
            dep_path = [s.strip() for s in dep_path_raw.replace("→", ">").split(">")]

        vulnerabilities.append(
            Vulnerability(
                vuln_id=vuln_id,
                cve=resolve(row, "cve"),
                title=resolve(row, "title"),
                package_name=package_name,
                installed_version=installed_version,
                vulnerable_range=resolve(row, "vulnerable_range"),
                fixed_version=resolve(row, "fixed_version"),
                severity=Vulnerability.normalise_severity(severity_raw),
                dependency_type=Vulnerability.normalise_dependency_type(dep_type),
                dependency_path=dep_path,
                raw=dict(row),
            )
        )

    return vulnerabilities, errors


def parse_vulnerabilities(
    file_path: str,
) -> tuple[list[Vulnerability], list[str], dict[str, str]]:
    """
    Entry point: auto-detect format and parse.

    Returns (vulnerabilities, errors, safe_versions) where safe_versions maps
    package name → the Snyk-recommended version that resolves ALL known
    vulnerabilities for that package (from ``remediation.upgrade``).
    For CSV and npm-audit sources the safe_versions dict will be empty.
    """
    path = Path(file_path)
    if not path.exists():
        return [], [f"File not found: {file_path}"], {}
    if not path.is_file():
        return [], [f"Not a file: {file_path}"], {}

    suffix = path.suffix.lower()
    if suffix == ".json":
        return parse_snyk_json(path)
    elif suffix == ".csv":
        vulns, errors = parse_snyk_csv(path)
        return vulns, errors, {}
    else:
        # Try JSON first, then CSV
        vulns, errors, safe_versions = parse_snyk_json(path)
        if vulns:
            return vulns, errors, safe_versions
        csv_vulns, csv_errors = parse_snyk_csv(path)
        return csv_vulns, csv_errors, {}


def deduplicate_vulnerabilities(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """
    Deduplicate by (vuln_id, package_name, installed_version).
    Keep the first occurrence; Snyk sometimes emits duplicate rows for
    the same vulnerability appearing via different dependency paths.
    """
    seen: set[tuple[str, str, str]] = set()
    result: list[Vulnerability] = []
    for v in vulns:
        key = (v.vuln_id, v.package_name, v.installed_version)
        if key not in seen:
            seen.add(key)
            result.append(v)
    return result
