"""
Tests for the Snyk vulnerability parser.
Run with: pytest tests/ -v
"""

from pathlib import Path
import pytest

from vuln_agent.tools.parser import (
    parse_snyk_json,
    parse_snyk_csv,
    parse_vulnerabilities,
    deduplicate_vulnerabilities,
)
from vuln_agent.models.vulnerability import (
    DependencyType,
    RemediationAction,
    Severity,
    Vulnerability,
)

FIXTURES = Path(__file__).parent / "fixtures"


class TestJsonParser:
    def test_parse_snyk_json_fixture(self):
        vulns, errors, safe_versions = parse_snyk_json(FIXTURES / "vulnerabilities.json")
        assert len(errors) == 0
        assert len(vulns) == 5

    def test_lodash_parsed_correctly(self):
        vulns, _, _safe = parse_snyk_json(FIXTURES / "vulnerabilities.json")
        lodash = next(v for v in vulns if v.package_name == "lodash")

        assert lodash.vuln_id == "SNYK-JS-LODASH-1040724"
        assert lodash.installed_version == "4.17.11"
        assert lodash.fixed_version == "4.17.21"
        assert lodash.severity == Severity.HIGH
        assert lodash.cve == "CVE-2020-8203"
        assert lodash.dependency_type == DependencyType.DIRECT  # from path len == 2

    def test_transitive_detected(self):
        vulns, _, _safe = parse_snyk_json(FIXTURES / "vulnerabilities.json")
        qs = next(v for v in vulns if v.package_name == "qs")
        assert qs.dependency_type == DependencyType.TRANSITIVE

    def test_severity_normalisation(self):
        vulns, _, _safe = parse_snyk_json(FIXTURES / "vulnerabilities.json")
        crypto = next(v for v in vulns if v.package_name == "crypto-old")
        assert crypto.severity == Severity.CRITICAL

    def test_safe_versions_extracted_from_remediation_block(self, tmp_path):
        """remediation.upgrade[pkg].upgradeTo is parsed into safe_versions."""
        import json
        data = {
            "vulnerabilities": [
                {
                    "id": "SNYK-JS-AXIOS-1",
                    "packageName": "axios",
                    "version": "0.21.1",
                    "severity": "high",
                    "upgradePath": [False, "axios@0.33.0"],
                    "from": ["app@1.0.0", "axios@0.21.1"],
                    "title": "SSRF",
                }
            ],
            "remediation": {
                "upgrade": {
                    "axios@0.21.1": {
                        "upgradeTo": "axios@0.33.0",
                        "vulns": ["SNYK-JS-AXIOS-1"],
                    }
                }
            },
        }
        f = tmp_path / "with_remediation.json"
        f.write_text(json.dumps(data))
        vulns, errors, safe_versions = parse_snyk_json(f)
        assert errors == []
        assert len(vulns) == 1
        # safe_versions should hold the package-level target
        assert safe_versions == {"axios": "0.33.0"}
        # and the vuln's fixed_version should be overwritten with it
        assert vulns[0].fixed_version == "0.33.0"

    def test_empty_json(self, tmp_path):
        f = tmp_path / "empty.json"
        f.write_text('{"vulnerabilities": []}')
        vulns, errors, safe_versions = parse_snyk_json(f)
        assert vulns == []
        assert errors == []
        assert safe_versions == {}

    def test_invalid_json(self, tmp_path):
        f = tmp_path / "bad.json"
        f.write_text("this is not json")
        vulns, errors, safe_versions = parse_snyk_json(f)
        assert vulns == []
        assert len(errors) > 0

    def test_unrecognised_schema(self, tmp_path):
        f = tmp_path / "unknown.json"
        f.write_text('{"someUnknownField": "value", "meta": {}}')
        vulns, errors, safe_versions = parse_snyk_json(f)
        assert len(errors) > 0
        assert "Unrecognised" in errors[0]

    def test_npm_audit_json(self, tmp_path):
        """Verify npm audit --json format is parsed."""
        audit_data = {
            "vulnerabilities": {
                "lodash": {
                    "name": "lodash",
                    "severity": "high",
                    "isDirect": True,
                    "via": [{"source": 1067826, "title": "Prototype Pollution"}],
                    "range": ">=0.0.0",
                    "nodes": ["node_modules/lodash"],
                    "fixAvailable": {"name": "lodash", "version": "4.17.21"},
                }
            }
        }
        import json
        f = tmp_path / "audit.json"
        f.write_text(json.dumps(audit_data))
        vulns, errors, safe_versions = parse_snyk_json(f)
        assert len(vulns) == 1
        assert vulns[0].package_name == "lodash"
        assert vulns[0].fixed_version == "4.17.21"
        assert vulns[0].dependency_type == DependencyType.DIRECT
        assert safe_versions == {}  # npm audit format has no remediation block


class TestCsvParser:
    def test_parse_csv_fixture(self):
        vulns, errors = parse_snyk_csv(FIXTURES / "vulnerabilities.csv")
        assert len(vulns) == 4
        assert len(errors) == 0

    def test_csv_lodash(self):
        vulns, _ = parse_snyk_csv(FIXTURES / "vulnerabilities.csv")
        lodash = next(v for v in vulns if v.package_name == "lodash")
        assert lodash.installed_version == "4.17.11"
        assert lodash.fixed_version == "4.17.21"
        assert lodash.severity == Severity.HIGH

    def test_empty_csv(self, tmp_path):
        f = tmp_path / "empty.csv"
        f.write_text("Vulnerability ID,Package name,Package version\n")
        vulns, errors = parse_snyk_csv(f)
        assert vulns == []

    def test_bom_handled(self, tmp_path):
        """CSV with UTF-8 BOM should parse correctly."""
        f = tmp_path / "bom.csv"
        f.write_bytes(
            b"\xef\xbb\xbf"
            + b"Vulnerability ID,Package name,Package version,Fixed in version,Severity,CVE,Title,Introduced through\n"
            + b"TEST-1,express,4.17.1,4.18.0,Medium,,test,express\n"
        )
        vulns, _ = parse_snyk_csv(f)
        assert len(vulns) == 1
        assert vulns[0].package_name == "express"


class TestAutoDetect:
    def test_detects_json(self):
        vulns, _, _safe = parse_vulnerabilities(str(FIXTURES / "vulnerabilities.json"))
        assert len(vulns) > 0

    def test_detects_csv(self):
        vulns, _, _safe = parse_vulnerabilities(str(FIXTURES / "vulnerabilities.csv"))
        assert len(vulns) > 0

    def test_missing_file(self):
        vulns, errors, safe_versions = parse_vulnerabilities("/nonexistent/path.json")
        assert vulns == []
        assert len(errors) > 0
        assert safe_versions == {}


class TestDeduplication:
    def test_deduplicates(self):
        v1 = Vulnerability(
            vuln_id="TEST-1", package_name="lodash",
            installed_version="4.17.11", severity="high",
        )
        v2 = Vulnerability(
            vuln_id="TEST-1", package_name="lodash",
            installed_version="4.17.11", severity="high",
        )
        result = deduplicate_vulnerabilities([v1, v2])
        assert len(result) == 1

    def test_keeps_different_packages(self):
        v1 = Vulnerability(
            vuln_id="TEST-1", package_name="lodash",
            installed_version="4.17.11", severity="high",
        )
        v2 = Vulnerability(
            vuln_id="TEST-2", package_name="axios",
            installed_version="0.21.1", severity="medium",
        )
        result = deduplicate_vulnerabilities([v1, v2])
        assert len(result) == 2


class TestVulnerabilityModel:
    def test_severity_normalisation(self):
        """'moderate' (npm) should map to MEDIUM."""
        v = Vulnerability(
            vuln_id="X", package_name="p", installed_version="1.0.0",
            severity="moderate",
        )
        assert v.severity == Severity.MEDIUM

    def test_version_prefix_stripped(self):
        v = Vulnerability(
            vuln_id="X", package_name="p",
            installed_version="^4.17.11",
            fixed_version=">=4.17.21",
        )
        assert v.installed_version == "4.17.11"
        assert v.fixed_version == "4.17.21"

    def test_is_direct(self):
        v = Vulnerability(
            vuln_id="X", package_name="p", installed_version="1.0.0",
            severity="high", dependency_type="direct",
        )
        assert v.is_direct is True
