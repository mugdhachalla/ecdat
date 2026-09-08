"""
Cryptographic Severity Policy Registry for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Section 9)
Model Version: ECDAT_RISK_V1

Encapsulates intrinsic cryptographic severity rules, distinguishing classical weaknesses
from quantum vulnerabilities. Completely decouples policy definitions from calculation logic.
"""

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from analysis.intelligence.contracts.risk_contract import CryptographicSeverity


POLICY_VERSION: str = "ECDAT_POLICY_V1"


@dataclass(frozen=True)
class CryptographicPolicyRecord:
    """
    Immutable specification record for an algorithm's cryptographic posture.

    Attributes:
        algorithm: Canonical algorithm identifier (e.g. 'MD5', 'RSA', 'AES').
        variant: Key length or curve parameterization (e.g. '2048', '256', None for any).
        operation: Target cryptographic operation (e.g. 'ENCRYPTION', 'SIGN', None for any).
        classical_status: Posture under classical cryptanalysis.
        quantum_status: Posture under quantum cryptanalysis (Shor's/Grover's).
        is_quantum_vulnerable: True if subject to Shor's algorithm on a CRQC.
        intrinsic_severity: CryptographicSeverity classification.
        rationale: Authoritative description of weakness or security margin.
        policy_reference: Standard citation (e.g. NIST SP 800-131A Rev. 2).
        policy_version: Version of the policy record.
    """
    algorithm: str
    classical_status: str
    quantum_status: str
    is_quantum_vulnerable: bool
    intrinsic_severity: CryptographicSeverity
    rationale: str
    policy_reference: str
    variant: Optional[str] = None
    operation: Optional[str] = None
    policy_version: str = POLICY_VERSION

    @property
    def severity_value(self) -> str:
        """Return the string enum value of intrinsic severity."""
        return self.intrinsic_severity.value


class SeverityPolicyRegistry:
    """
    Registry of approved cryptographic policy records for ECDAT_RISK_V1.

    Provides deterministic lookup based on canonical algorithm name, optional variant,
    and optional operation. Does NOT perform heuristic guessing or invoke external models.
    """

    def __init__(self):
        self._records: Dict[str, CryptographicPolicyRecord] = {}
        self._variant_records: Dict[Tuple[str, str], CryptographicPolicyRecord] = {}

    def register(self, record: CryptographicPolicyRecord) -> None:
        """Register a cryptographic policy record."""
        algo_key = record.algorithm.strip().upper()
        if record.variant:
            variant_key = (algo_key, record.variant.strip().upper())
            self._variant_records[variant_key] = record
        else:
            self._records[algo_key] = record

    def get(
        self,
        algorithm: str,
        variant: Optional[str] = None,
        operation: Optional[str] = None,
    ) -> Optional[CryptographicPolicyRecord]:
        """
        Lookup a cryptographic policy record.

        Checks variant-specific policy first, falling back to algorithm-level policy.
        Returns None if unrecognized.
        """
        if not algorithm or not str(algorithm).strip():
            return None

        algo_key = str(algorithm).strip().upper()

        # Check variant-specific policy if variant provided
        if variant and str(variant).strip():
            variant_key = (algo_key, str(variant).strip().upper())
            if variant_key in self._variant_records:
                return self._variant_records[variant_key]

        # Check algorithm-level policy
        if algo_key in self._records:
            return self._records[algo_key]

        return None

    @classmethod
    def create_default(cls) -> "SeverityPolicyRegistry":
        """
        Create and populate the default registry according to docs/risk_model_specification.md Section 9.3.
        """
        registry = cls()

        # 1. MD5: CRITICAL (Classical collision resistance broken)
        registry.register(
            CryptographicPolicyRecord(
                algorithm="MD5",
                classical_status="Broken",
                quantum_status="Broken",
                is_quantum_vulnerable=False,
                intrinsic_severity=CryptographicSeverity.CRITICAL,
                rationale="Complete collision resistance breakdown. Exploitable in seconds.",
                policy_reference="NIST SP 800-131A Rev. 2 §3",
            )
        )

        # 2. SHA1: HIGH (Classical collision attacks)
        registry.register(
            CryptographicPolicyRecord(
                algorithm="SHA1",
                classical_status="Deprecated / Broken",
                quantum_status="Broken",
                is_quantum_vulnerable=False,
                intrinsic_severity=CryptographicSeverity.HIGH,
                rationale="Practical collision attacks (SHAttered, 2017). Disallowed by NIST for digital signatures.",
                policy_reference="NIST SP 800-131A Rev. 2",
            )
        )

        # 3. TripleDES: HIGH (64-bit Sweet32 attack, deprecated)
        registry.register(
            CryptographicPolicyRecord(
                algorithm="TRIPLEDES",
                classical_status="Legacy / Disallowed",
                quantum_status="Broken (Short Block)",
                is_quantum_vulnerable=False,
                intrinsic_severity=CryptographicSeverity.HIGH,
                rationale="64-bit block size vulnerable to Sweet32 birthday attacks. Disallowed after 2023.",
                policy_reference="NIST SP 800-131A Rev. 2",
            )
        )

        # 4. DES: CRITICAL (Single DES 56-bit key length broken by brute force)
        registry.register(
            CryptographicPolicyRecord(
                algorithm="DES",
                classical_status="Broken",
                quantum_status="Broken",
                is_quantum_vulnerable=False,
                intrinsic_severity=CryptographicSeverity.CRITICAL,
                rationale="Single DES 56-bit key length is broken by brute force. Disallowed by NIST.",
                policy_reference="NIST SP 800-131A Rev. 2",
            )
        )

        # 5. RSA: HIGH (Quantum-vulnerable to Shor's algorithm, classical acceptable >= 2048)
        registry.register(
            CryptographicPolicyRecord(
                algorithm="RSA",
                classical_status="Acceptable (>= 2048)",
                quantum_status="Vulnerable",
                is_quantum_vulnerable=True,
                intrinsic_severity=CryptographicSeverity.HIGH,
                rationale="Completely broken by Shor's algorithm on a CRQC.",
                policy_reference="NIST IR 8547, FIPS 204",
            )
        )

        # 6. ECDSA: HIGH (Quantum-vulnerable to Shor's algorithm, discrete logarithm)
        registry.register(
            CryptographicPolicyRecord(
                algorithm="ECDSA",
                classical_status="Acceptable",
                quantum_status="Vulnerable",
                is_quantum_vulnerable=True,
                intrinsic_severity=CryptographicSeverity.HIGH,
                rationale="Discrete logarithm broken by Shor's algorithm on a CRQC.",
                policy_reference="NIST IR 8547, FIPS 204",
            )
        )

        # 7. ECDH: HIGH (Quantum-vulnerable, HNDL risk)
        registry.register(
            CryptographicPolicyRecord(
                algorithm="ECDH",
                classical_status="Acceptable",
                quantum_status="Vulnerable",
                is_quantum_vulnerable=True,
                intrinsic_severity=CryptographicSeverity.HIGH,
                rationale="Vulnerable to 'Harvest Now, Decrypt Later' (HNDL) and Shor's algorithm.",
                policy_reference="NIST IR 8547, FIPS 203",
            )
        )

        # 8. AES: LOW (Quantum-secure Grover margin, strong classical cipher)
        registry.register(
            CryptographicPolicyRecord(
                algorithm="AES",
                classical_status="Strong",
                quantum_status="Secure (Grover Margin)",
                is_quantum_vulnerable=False,
                intrinsic_severity=CryptographicSeverity.LOW,
                rationale="128-bit post-quantum security level under Grover's search algorithm.",
                policy_reference="NIST PQC FAQ",
            )
        )

        # 9. SHA256: LOW (Quantum-secure preimage margin, strong classical hash)
        registry.register(
            CryptographicPolicyRecord(
                algorithm="SHA256",
                classical_status="Strong",
                quantum_status="Secure (Preimage Margin)",
                is_quantum_vulnerable=False,
                intrinsic_severity=CryptographicSeverity.LOW,
                rationale="Preimage resistance reduced to 2^128 under Grover's algorithm, maintaining robust security margin.",
                policy_reference="NIST PQC FAQ",
            )
        )

        return registry

