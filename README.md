# RecoveryProof — Repo 21

Offline Python standard-library forensic timeline and append-only historical evidence reconciliation. RecoveryProof does not edit upstream repositories or rewrite LIVE_LOG history.

## Forensic result

**RECONCILED — Repo7/Repo8 completion order**, with exact cause NOT VERIFIED.

The historical LIVE_LOG inversion is preserved:
- Line 153 says DependencyProof Repo7 completed at 2026-12-16T00:45:00-06:00.
- Line 155 says BuildProof Repo8 completed at 2026-12-16T00:39:47-0600.

Independent corroboration:
- The hash-validated RT board SOLVED event for DependencyProof is sequence 134 at 2026-12-16T00:33:56.567738-06:00.
- The hash-validated RT board SOLVED event for BuildProof is sequence 139 at 2026-12-16T00:39:47.451592-06:00.
- DependencyProof TESTS.txt mtime: 00:33:44.485 CST; its manifest was written immediately afterward.
- BuildProof TESTS.txt mtime: 00:39:34.545 CST; its manifest was written immediately afterward.
- Both repository manifests verify, and the original line hashes are recorded in examples/errata.jsonl.

This corroborates the completion order DependencyProof before BuildProof. The Repo8 log time agrees with its board SOLVED event to under one second. The Repo7 log time is about 11m03s later than its board SOLVED event. The benign classification is TIMESTAMP_TRANSCRIPTION_MISMATCH, likely a transcription/stale timestamp. The exact cause, trusted wall-clock accuracy and actor intent remain NOT VERIFIED; no tampering indicators were observed. This is a chronology reconciliation, not a claim that the original timestamp was changed or that timestamps are cryptographically trusted.

## Components

- recoveryproof/core.py: 21-manifest verification, board hash-chain/gap/fork/duplicate/inversion scanner, LIVE_LOG timestamp inversion/duplicate scanner, Repo7/Repo8 evidence timeline, clock-skew threshold, classification, errata creation and independent re-verification.
- recoveryproof/audit.py: redacted append-only SHA-256 hash-chain audit.
- recoveryproof/cli.py: offline evaluation and verification commands.
- schemas/: RecoveryErrata/1, RecoveryReport/1, RecoveryBundle/1.
- examples/errata.jsonl: separate append-only correction record. Original LIVE_LOG lines remain byte-identical.
- examples/live-recovery-report.json: complete evidence and recovery plan.
- examples/offline-recovery-bundle.json: portable offline evidence bundle.
- examples/recovery-audit.jsonl: redacted audit receipts.

## CLI

    python3 -m recoveryproof evaluate-live
    python3 -m recoveryproof verify-errata
    python3 -m recoveryproof verify-audit
    python3 -m recoveryproof verify-bundle

evaluate-live creates an erratum only if one does not already exist, independently verifies it, writes the report and offline bundle, and appends an audit receipt. It returns 0 only when all 21 upstream manifests verify and the erratum is RECONCILED and valid; otherwise it returns 2 (BLOCK).

## Reconciliation policy

RECONCILED requires: valid board chain; Repo7/Repo8 manifests valid; board SOLVED sequence and times ordered; per-file TESTS.txt mtimes ordered; board-to-test mtime skew within 120 seconds; and Repo8's LIVE_LOG time agrees with its SOLVED event within 3 seconds. Missing evidence, invalid board chain, uncorroborated claims or clock-skew suspicion return BLOCK. Errata verification recomputes the finding from current evidence and checks original line hashes, original log prefix, evidence fields and verdict; a self-hashed forged record cannot promote BLOCK to RECONCILED.

## Preservation and limits

No historical LIVE_LOG lines or upstream files are rewritten. Errata references exact source line SHA-256 values and the original complete log prefix digest. Future checkpoint entries may be appended after this report. Board hashes establish byte-chain continuity, not trusted time or author identity. Filesystem mtimes are mutable and not trusted timestamps. No signed timestamp authority or source-control history was available. No claim about actor intent or tampering is made. Hash chains are tamper-evident, not immutable against a privileged complete rewrite.

No network, phone, installation, credentials, secrets, spend, signup, actual execution, release, commit, push, publish or GitHub operations.

## Inconsistency classification
- TIMESTAMP_TRANSCRIPTION_MISMATCH: line order and independently corroborated board completion sequence agree, while a recorded timestamp differs materially from its completion receipt.
- CLOCK_SKEW_SUSPECTED: board SOLVED time and corresponding TESTS.txt mtime differ by more than 120 seconds; fail closed.
- OUT_OF_ORDER_APPEND_SUSPECTED: board completion sequence conflicts with the order of referenced LIVE_LOG entries; fail closed.
- UNRESOLVED_TEMPORAL_INCONSISTENCY: evidence is missing or insufficient; fail closed.
- Absence of tampering indicators is not proof of authenticity.
