"""
Scenario Evaluator for ECDAT Controlled Scenarios.

Compares ECDAT's current, stable output (Discovery -> Evidence, plus
Confidence as informational context) against the independent
ground_truth.json of each scenario under demo_scenarios/.

This tool is intentionally separate from demo_repository/validate_demo.py
and does not modify or replace it. It does not assume any Risk, PQC,
Runtime, Shadow, or Drift API -- those components do not exist yet, and
this evaluator only checks what the current, implemented pipeline
(Discovery, Evidence, Confidence) can actually produce.

Ground truth is treated as the independent source of truth for each
scenario. It is deliberately NOT a mirror of ECDAT's internal
EvidenceResult / ConfidenceResult schemas -- see demo_scenarios/README.md.

Usage:
    python3 validate_scenarios.py                 # evaluate every scenario
    python3 validate_scenarios.py shadow_crypto    # evaluate one scenario
"""

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent
SCENARIOS_ROOT = PROJECT_ROOT / "demo_scenarios"

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.discovery.repository_scanner import RepositoryScanner
from analysis.intelligence.evidence.evidence_pipeline import EvidencePipeline
from analysis.normalization.findings import CryptoFinding

# ConfidencePipeline is used for informational reporting only. It is
# wrapped so a future change to that module cannot break this evaluator's
# core comparison logic.
try:
    from analysis.intelligence.confidence.pipeline import ConfidencePipeline
except Exception:  # pragma: no cover - defensive only
    ConfidencePipeline = None


REQUIRED_TOP_LEVEL_KEYS = {
    "schema_version",
    "scenario",
    "scenario_type",
    "description",
    "expected_findings",
    "expected_absent",
    "scenario_assertions",
}

REQUIRED_EXPECTED_FINDING_KEYS = {
    "case_id",
    "algorithm",
    "variant",
    "operation",
    "file",
    "expected_evidence_sources",
}

REQUIRED_EVIDENCE_SOURCE_KEYS = {"SOURCE_CODE", "CONFIGURATION", "DEPENDENCY", "CERTIFICATE", "RUNTIME"}

REQUIRED_ABSENT_KEYS = {"algorithm", "reason"}


@dataclass
class FindingCheck:
    case_id: str
    algorithm: str
    operation: str
    file: str
    matched: bool
    finding_id: Optional[str] = None
    evidence_mismatches: List[str] = field(default_factory=list)
    detail: str = ""


@dataclass
class AbsentCheck:
    algorithm: str
    violated: bool
    detail: str = ""


@dataclass
class ScenarioReport:
    scenario: str
    scenario_dir: Path
    schema_errors: List[str] = field(default_factory=list)
    file_errors: List[str] = field(default_factory=list)
    finding_checks: List[FindingCheck] = field(default_factory=list)
    absent_checks: List[AbsentCheck] = field(default_factory=list)
    unexpected_findings: List[Dict[str, Any]] = field(default_factory=list)
    confidence_info: List[str] = field(default_factory=list)
    fatal_error: Optional[str] = None

    @property
    def structural_ok(self) -> bool:
        return not self.schema_errors and not self.file_errors and not self.fatal_error

    @property
    def passed(self) -> bool:
        if not self.structural_ok:
            return False
        if any(not fc.matched or fc.evidence_mismatches for fc in self.finding_checks):
            return False
        if any(ac.violated for ac in self.absent_checks):
            return False
        return True

    @property
    def metrics(self) -> Dict[str, Optional[float]]:
        tp = sum(1 for fc in self.finding_checks if fc.matched)
        fn = sum(1 for fc in self.finding_checks if not fc.matched)
        fp = len(self.unexpected_findings)
        precision = tp / (tp + fp) if (tp + fp) > 0 else None
        recall = tp / (tp + fn) if (tp + fn) > 0 else None
        f1 = None
        if precision is not None and recall is not None and (precision + recall) > 0:
            f1 = 2 * precision * recall / (precision + recall)
        return {"true_positives": tp, "false_negatives": fn, "false_positives": fp,
                "precision": precision, "recall": recall, "f1": f1}


def discover_scenario_dirs() -> List[Path]:
    if not SCENARIOS_ROOT.exists():
        return []
    return sorted(
        p.parent for p in SCENARIOS_ROOT.glob("*/ground_truth.json") if p.is_file()
    )


def load_ground_truth(scenario_dir: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    gt_path = scenario_dir / "ground_truth.json"
    if not gt_path.exists():
        return None, f"ground_truth.json not found at {gt_path}"
    try:
        raw = gt_path.read_text(encoding="utf-8")
    except Exception as e:
        return None, f"Could not read ground_truth.json: {e}"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        return None, f"ground_truth.json is not valid JSON: {e}"
    if not isinstance(data, dict):
        return None, "ground_truth.json must contain a single JSON object at the top level."
    return data, None


def validate_schema(gt: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    missing_top = REQUIRED_TOP_LEVEL_KEYS - set(gt.keys())
    if missing_top:
        errors.append(f"Missing required top-level keys: {sorted(missing_top)}")
        return errors  # further checks would be unreliable

    if not isinstance(gt["expected_findings"], list):
        errors.append("'expected_findings' must be a list.")
    else:
        seen_case_ids: Set[str] = set()
        for idx, entry in enumerate(gt["expected_findings"]):
            if not isinstance(entry, dict):
                errors.append(f"expected_findings[{idx}] must be an object.")
                continue
            missing = REQUIRED_EXPECTED_FINDING_KEYS - set(entry.keys())
            if missing:
                errors.append(f"expected_findings[{idx}] missing keys: {sorted(missing)}")
                continue
            case_id = entry["case_id"]
            if case_id in seen_case_ids:
                errors.append(f"Duplicate case_id in expected_findings: {case_id}")
            seen_case_ids.add(case_id)
            sources = entry.get("expected_evidence_sources", {})
            if not isinstance(sources, dict) or set(sources.keys()) != REQUIRED_EVIDENCE_SOURCE_KEYS:
                errors.append(
                    f"expected_findings[{idx}] ('{case_id}') expected_evidence_sources must define "
                    f"exactly the keys {sorted(REQUIRED_EVIDENCE_SOURCE_KEYS)}."
                )

    if not isinstance(gt["expected_absent"], list):
        errors.append("'expected_absent' must be a list.")
    else:
        for idx, entry in enumerate(gt["expected_absent"]):
            if not isinstance(entry, dict):
                errors.append(f"expected_absent[{idx}] must be an object.")
                continue
            missing = REQUIRED_ABSENT_KEYS - set(entry.keys())
            if missing:
                errors.append(f"expected_absent[{idx}] missing keys: {sorted(missing)}")

    return errors


def validate_referenced_files_exist(scenario_dir: Path, gt: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    for entry in gt.get("expected_findings", []):
        if not isinstance(entry, dict) or "file" not in entry:
            continue
        rel_file = entry["file"]
        full_path = scenario_dir / rel_file
        if not full_path.exists():
            errors.append(
                f"expected_findings entry '{entry.get('case_id', '?')}' references "
                f"missing file: {rel_file}"
            )
    return errors


def run_pipeline(scenario_dir: Path) -> Tuple[List[CryptoFinding], Dict[str, Any]]:
    scanner = RepositoryScanner()
    findings = scanner.scan_repository(scenario_dir)
    evidence_pipeline = EvidencePipeline()
    evidence_map = evidence_pipeline.process_findings(findings, scenario_dir)
    return findings, evidence_map


def run_confidence_informational(evidence_map: Dict[str, Any]) -> List[str]:
    """Best-effort, informational-only confidence summary. Never affects pass/fail."""
    lines: List[str] = []
    if ConfidencePipeline is None:
        return ["Confidence Engine unavailable; skipped (informational only)."]
    try:
        pipeline = ConfidencePipeline()
        for finding_id, evidence_result in evidence_map.items():
            result = pipeline.assess_finding(evidence_result)
            lines.append(
                f"{finding_id}: score={result.confidence_score:.4f} "
                f"classification={result.classification}"
            )
    except Exception as e:  # pragma: no cover - defensive only
        lines.append(f"Confidence assessment failed (informational only): {e}")
    return lines


def match_finding(
    findings: List[CryptoFinding],
    expected: Dict[str, Any],
    used: Set[str],
) -> Optional[CryptoFinding]:
    for f in findings:
        if f.id in used:
            continue
        if f.algorithm != expected["algorithm"]:
            continue
        if f.operation != expected["operation"]:
            continue
        if f.file != expected["file"]:
            continue
        expected_variant = expected.get("variant")
        if expected_variant is not None and str(f.variant) != str(expected_variant):
            continue
        return f
    return None


def evaluate_scenario(scenario_dir: Path) -> ScenarioReport:
    scenario_name = scenario_dir.name
    report = ScenarioReport(scenario=scenario_name, scenario_dir=scenario_dir)

    gt, load_error = load_ground_truth(scenario_dir)
    if load_error:
        report.fatal_error = load_error
        return report

    report.schema_errors = validate_schema(gt)
    if report.schema_errors:
        return report

    report.file_errors = validate_referenced_files_exist(scenario_dir, gt)
    if report.file_errors:
        return report

    try:
        findings, evidence_map = run_pipeline(scenario_dir)
    except Exception as e:
        report.fatal_error = f"Discovery/Evidence pipeline raised an exception: {e}"
        return report

    used_finding_ids: Set[str] = set()

    for expected in gt["expected_findings"]:
        case_id = expected["case_id"]
        matched = match_finding(findings, expected, used_finding_ids)
        if matched is None:
            report.finding_checks.append(FindingCheck(
                case_id=case_id,
                algorithm=expected["algorithm"],
                operation=expected["operation"],
                file=expected["file"],
                matched=False,
                detail="No matching CryptoFinding was discovered.",
            ))
            continue

        used_finding_ids.add(matched.id)
        evidence_result = evidence_map.get(matched.id)
        actual_sources = {item.source for item in evidence_result.evidence_items} if evidence_result else set()

        mismatches: List[str] = []
        for source_name, expected_present in expected["expected_evidence_sources"].items():
            actual_present = source_name in actual_sources
            if bool(expected_present) != actual_present:
                mismatches.append(
                    f"{source_name}: expected_present={expected_present} actual_present={actual_present}"
                )

        report.finding_checks.append(FindingCheck(
            case_id=case_id,
            algorithm=expected["algorithm"],
            operation=expected["operation"],
            file=expected["file"],
            matched=True,
            finding_id=matched.id,
            evidence_mismatches=mismatches,
        ))

    for absent_entry in gt["expected_absent"]:
        algo = absent_entry["algorithm"]
        violating = [f for f in findings if f.algorithm == algo]
        report.absent_checks.append(AbsentCheck(
            algorithm=algo,
            violated=bool(violating),
            detail=(
                f"Found {len(violating)} unexpected finding(s) for algorithm '{algo}': "
                f"{[f.id for f in violating]}"
            ) if violating else "Confirmed absent, as expected.",
        ))

    report.unexpected_findings = [
        f.to_dict() for f in findings if f.id not in used_finding_ids
    ]

    report.confidence_info = run_confidence_informational(evidence_map)

    return report


def print_report(report: ScenarioReport) -> None:
    print(f"\n=== Scenario: {report.scenario} ===")

    if report.fatal_error:
        print(f"  [FATAL] {report.fatal_error}")
        return

    if report.schema_errors:
        print("  [FATAL] ground_truth.json schema errors:")
        for err in report.schema_errors:
            print(f"    - {err}")
        return

    if report.file_errors:
        print("  [FATAL] Referenced file errors:")
        for err in report.file_errors:
            print(f"    - {err}")
        return

    print("  Expected findings:")
    for fc in report.finding_checks:
        status = "PASS" if fc.matched and not fc.evidence_mismatches else "FAIL"
        loc = f"{fc.algorithm} {fc.operation} {fc.file}"
        if not fc.matched:
            print(f"    [{status}] {fc.case_id} ({loc}) -> NOT FOUND")
        else:
            print(f"    [{status}] {fc.case_id} ({loc}) -> found (finding_id={fc.finding_id})")
            for mismatch in fc.evidence_mismatches:
                print(f"        evidence mismatch: {mismatch}")

    if report.absent_checks:
        print("  Expected-absent checks:")
        for ac in report.absent_checks:
            status = "FAIL" if ac.violated else "PASS"
            print(f"    [{status}] {ac.algorithm}: {ac.detail}")

    if report.unexpected_findings:
        print("  Unexpected additional findings (not declared in ground truth):")
        for f in report.unexpected_findings:
            print(f"    - {f['algorithm']} {f['operation']} {f['file']} (id={f['id']})")
    else:
        print("  Unexpected additional findings: none")

    if report.confidence_info:
        print("  Confidence (informational only, not scored against ground truth):")
        for line in report.confidence_info:
            print(f"    - {line}")

    m = report.metrics
    precision = f"{m['precision']:.2f}" if m["precision"] is not None else "n/a"
    recall = f"{m['recall']:.2f}" if m["recall"] is not None else "n/a"
    f1 = f"{m['f1']:.2f}" if m["f1"] is not None else "n/a"
    print(
        f"  Metrics: TP={m['true_positives']} FN={m['false_negatives']} "
        f"FP={m['false_positives']} precision={precision} recall={recall} f1={f1}"
    )
    print(f"  Scenario result: {'PASS' if report.passed else 'FAIL'}")


def main() -> int:
    requested = set(sys.argv[1:])
    scenario_dirs = discover_scenario_dirs()

    if not scenario_dirs:
        print(f"No scenarios found under {SCENARIOS_ROOT}")
        return 1

    if requested:
        scenario_dirs = [d for d in scenario_dirs if d.name in requested]
        missing = requested - {d.name for d in scenario_dirs}
        for name in sorted(missing):
            print(f"Requested scenario not found: {name}")
        if not scenario_dirs:
            return 1

    reports = [evaluate_scenario(d) for d in scenario_dirs]
    for report in reports:
        print_report(report)

    print("\n=== Summary ===")
    all_passed = True
    for report in reports:
        status = "PASS" if report.passed else "FAIL"
        if not report.passed:
            all_passed = False
        print(f"  {report.scenario}: {status}")

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
