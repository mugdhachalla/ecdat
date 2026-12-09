"""
Finding-identity tests for repeated occurrences (finding ID collision fix).

Finding ids exclude the line number by design. Before this fix, two
identical operations in the same file (same asset, file, algorithm,
operation and variant) received the same id and were collapsed into one
persisted finding, with evidence/risk/PQC results overwriting each other.

RepositoryScanner now assigns occurrence indices after its deterministic
sort: the first occurrence keeps the original id, later occurrences get a
distinct id derived from the same generator with an "#occurrence=<n>"
qualifier suffix.
"""

import sqlite3
from pathlib import Path
from typing import Dict, List

import pytest

from analysis.api.services.scan_service import run_scan
from analysis.discovery.repository_scanner import RepositoryScanner
from analysis.intelligence.confidence.pipeline import ConfidencePipeline
from analysis.intelligence.evidence.evidence_pipeline import EvidencePipeline
from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.pqc.pipeline import PQCEngine
from analysis.intelligence.risk.pipeline import RiskEngine
from analysis.normalization.id_generator import generate_finding_id

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# IDs produced by the scanner before the occurrence-index change (captured
# from commit 34601e6's RepositoryScanner). None of these collide, so all of
# them must stay exactly as they were.
GOLDEN_DEMO_IDS: Dict[str, List[str]] = {
    "demo_repository": [
        "crypto_0df05edb672b", "crypto_1764ba28bb33", "crypto_9e336a549cd8",
        "crypto_b63e5ab02bb7", "crypto_ee9fc7d25467",
    ],
    "demo_scenarios/configuration_mismatch": ["crypto_b08ca113e86d"],
    "demo_scenarios/dependency_only": ["crypto_2dab113c7abd"],
    "demo_scenarios/runtime_corroborated": ["crypto_56e22a89ed2a", "crypto_7c5f0f0b8601"],
    "demo_scenarios/shadow_crypto": ["crypto_79a426b7ee9c"],
}

PY_HASH_CALL = "    return hashlib.md5({arg}).hexdigest()\n"
JAVA_TEMPLATE = """import java.security.MessageDigest;
class Digests {{
{methods}}}
"""
JAVA_METHOD = '  byte[] m{n}(byte[] x) throws Exception {{ return MessageDigest.getInstance("MD5").digest(x); }}\n'
JS_LINE = "function f{n}(x) {{ return crypto.createHash('md5').update(x).digest('hex'); }}\n"


def _write_python(root: Path, count: int, padding: int = 0, name: str = "hashes.py") -> Path:
    body = "import hashlib\n" + "# unrelated line\n" * padding
    for n in range(count):
        body += f"def f{n}(x):\n" + PY_HASH_CALL.format(arg="x")
    path = root / "svc" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    return path


def _write_java(root: Path, count: int) -> None:
    methods = "".join(JAVA_METHOD.format(n=n) for n in range(count))
    path = root / "svc" / "Digests.java"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(JAVA_TEMPLATE.format(methods=methods))


def _write_js(root: Path, count: int) -> None:
    body = "const crypto = require('crypto');\n" + "".join(JS_LINE.format(n=n) for n in range(count))
    path = root / "svc" / "digests.js"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)


def _scan(root: Path):
    return RepositoryScanner().scan_repository(root)


def _base_id(finding) -> str:
    """The id the finding would have had before the occurrence-index rule."""
    return generate_finding_id(
        asset=finding.asset, file_path=finding.file, algorithm=finding.algorithm,
        operation=finding.operation, qualifier=finding.variant,
    )


# ---------------------------------------------------------------------------
# Discovery: distinct, deterministic, backward-compatible ids
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("writer,suffix", [
    (_write_python, ".py"), (_write_java, ".java"), (_write_js, ".js"),
], ids=["python", "java", "javascript"])
def test_repeated_occurrences_get_distinct_ids_in_every_language(tmp_path, writer, suffix):
    writer(tmp_path, 3)
    findings = [f for f in _scan(tmp_path) if f.file.endswith(suffix)]
    assert len(findings) == 3
    assert [f.algorithm for f in findings] == ["MD5"] * 3
    ids = [f.id for f in findings]
    assert len(set(ids)) == 3
    # First occurrence keeps exactly the pre-fix id; later ones differ from it.
    assert ids[0] == _base_id(findings[0])
    assert all(i != ids[0] for i in ids[1:])
    # Lines are strictly increasing, i.e. occurrence order follows source order.
    assert [f.line for f in findings] == sorted({f.line for f in findings})


def test_single_occurrence_id_is_unchanged(tmp_path):
    _write_python(tmp_path, 1)
    (finding,) = _scan(tmp_path)
    assert finding.id == _base_id(finding)


@pytest.mark.parametrize("repository", sorted(GOLDEN_DEMO_IDS))
def test_existing_demo_finding_ids_are_unchanged(repository):
    ids = sorted(f.id for f in _scan(PROJECT_ROOT / repository))
    assert ids == GOLDEN_DEMO_IDS[repository]


def test_ids_are_deterministic_across_scans(tmp_path):
    _write_python(tmp_path, 3)
    _write_java(tmp_path, 2)
    _write_js(tmp_path, 2)
    first = [(f.id, f.file, f.line) for f in _scan(tmp_path)]
    second = [(f.id, f.file, f.line) for f in _scan(tmp_path)]
    assert first == second
    assert len({i for i, _, _ in first}) == len(first)


def test_ids_stable_when_unrelated_lines_are_added_or_removed(tmp_path):
    _write_python(tmp_path, 3, padding=0)
    before = _scan(tmp_path)
    _write_python(tmp_path, 3, padding=7)          # 7 unrelated lines inserted above
    after = _scan(tmp_path)
    assert [f.id for f in before] == [f.id for f in after]
    assert [f.line + 7 for f in before] == [f.line for f in after]


def test_occurrence_numbering_is_per_file(tmp_path):
    _write_python(tmp_path, 2, name="a.py")
    _write_python(tmp_path, 2, name="b.py")
    findings = _scan(tmp_path)
    assert len(findings) == 4
    assert len({f.id for f in findings}) == 4
    for name in ("svc/a.py", "svc/b.py"):
        first = next(f for f in findings if f.file == name)
        assert first.id == _base_id(first)


def test_different_variants_are_not_renumbered(tmp_path):
    src = tmp_path / "svc" / "keys.py"
    src.parent.mkdir(parents=True)
    src.write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "def a():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "def b():\n    return rsa.generate_private_key(public_exponent=65537, key_size=4096)\n"
    )
    findings = _scan(tmp_path)
    assert {f.variant for f in findings} == {"2048", "4096"}
    for f in findings:
        assert f.id == _base_id(f)  # distinct variants never collided; ids untouched


def test_documented_limitation_removing_earlier_occurrence_renumbers(tmp_path):
    """
    Documented limitation: ids follow occurrence order within a file. When an
    earlier occurrence is removed, the next one takes over its id (and, once
    persisted, its risk/PQC history).
    """
    _write_python(tmp_path, 2)
    first_scan = _scan(tmp_path)
    _write_python(tmp_path, 1)
    (remaining,) = _scan(tmp_path)
    assert remaining.id == first_scan[0].id


# ---------------------------------------------------------------------------
# Downstream pipeline: evidence, confidence, risk and PQC per occurrence
# ---------------------------------------------------------------------------

def test_each_occurrence_keeps_its_own_evidence_risk_and_pqc(tmp_path):
    _write_python(tmp_path, 2)
    _write_java(tmp_path, 2)
    _write_js(tmp_path, 2)
    findings = _scan(tmp_path)
    assert len(findings) == 6

    evidence = EvidencePipeline().process_findings(findings, tmp_path)
    confidence = ConfidencePipeline().process_evidence_results(evidence)
    risk = RiskEngine().assess_batch(findings, confidence)
    pqc = PQCEngine().recommend_batch(findings, risk)

    for mapping in (evidence, confidence, risk, pqc):
        assert set(mapping) == {f.id for f in findings}

    for f in findings:
        locations = {i.location for i in evidence[f.id].evidence_items if i.source == "SOURCE_CODE"}
        assert locations == {f"{f.file}:{f.line}"}
        assert risk[f.id].finding_id == f.id
        assert risk[f.id].cryptographic_severity == "CRITICAL"   # MD5
        assert pqc[f.id].finding_id == f.id
        assert pqc[f.id].recommended_action == "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY"


# ---------------------------------------------------------------------------
# Persistence and API
# ---------------------------------------------------------------------------

def _db_finding_count(db_path: Path) -> int:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    finally:
        conn.close()


def test_run_scan_persists_one_row_per_occurrence(tmp_path):
    repo = tmp_path / "repo"
    _write_python(repo, 3)
    conn = create_database(str(tmp_path / "ecdat.db"))
    try:
        result = run_scan(conn, repo, "repo")
        rows = conn.execute("SELECT finding_id, line FROM findings ORDER BY line").fetchall()
        risk_rows = conn.execute(
            "SELECT finding_id, COUNT(*) FROM risk_assessments GROUP BY finding_id").fetchall()
        pqc_rows = conn.execute(
            "SELECT finding_id, COUNT(*) FROM recommendations GROUP BY finding_id").fetchall()
        evidence_rows = conn.execute(
            "SELECT finding_id, location FROM evidence WHERE source = 'SOURCE_CODE'").fetchall()
    finally:
        conn.close()

    assert len(result.finding_ids) == len(set(result.finding_ids)) == 3
    assert result.findings_count == len(rows) == 3
    assert [r[0] for r in rows] == result.finding_ids
    # Exactly one risk assessment and one PQC recommendation per occurrence per scan.
    assert sorted(r[0] for r in risk_rows) == sorted(result.finding_ids)
    assert all(count == 1 for _, count in risk_rows)
    assert sorted(r[0] for r in pqc_rows) == sorted(result.finding_ids)
    assert all(count == 1 for _, count in pqc_rows)
    lines_by_id = {fid: line for fid, line in rows}
    assert {fid: loc for fid, loc in evidence_rows} == {
        fid: f"svc/hashes.py:{line}" for fid, line in lines_by_id.items()
    }


def test_scan_api_finding_ids_unique_and_match_database(api_client, tmp_path):
    repo = tmp_path / "repo"
    _write_python(repo, 2)
    _write_java(repo, 2)
    _write_js(repo, 2)

    resp = api_client.post("/api/v1/scans", json={"repository_path": str(repo)})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    ids = body["finding_ids"]
    assert len(ids) == len(set(ids)) == body["findings_count"] == 6
    assert _db_finding_count(tmp_path / "ecdat_test.db") == 6

    overview = api_client.get(f"/api/v1/repositories/{body['repository_id']}").json()
    assert overview["finding_count"] == 6

    for fid in ids:
        detail = api_client.get(f"/api/v1/findings/{fid}").json()
        line = detail["finding"]["line"]
        sources = [e for e in detail["evidence"] if e["source"] == "SOURCE_CODE"]
        assert [e["location"] for e in sources] == [f"{detail['finding']['file']}:{line}"]
        assert detail["risk_assessment"]["finding_id"] == fid
        assert detail["pqc_recommendation"]["finding_id"] == fid

    # Re-scanning is idempotent for identity: same ids, same row count,
    # and history grows by exactly one assessment per occurrence.
    again = api_client.post("/api/v1/scans", json={"repository_path": str(repo)}).json()
    assert again["finding_ids"] == ids
    assert _db_finding_count(tmp_path / "ecdat_test.db") == 6
    for fid in ids:
        assert len(api_client.get(f"/api/v1/findings/{fid}/risk/history").json()) == 2
        assert len(api_client.get(f"/api/v1/findings/{fid}/pqc/history").json()) == 2
