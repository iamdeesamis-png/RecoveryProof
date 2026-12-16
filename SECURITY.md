# RecoveryProof security boundary

- Python standard library only. No sockets, HTTP clients, subprocess, network, install, eval or exec.
- Read-only access to 21 upstream repositories and RT board/LIVE_LOG.
- Writes only to RecoveryProof examples/report, errata and audit outputs.
- Never rewrites historical LIVE_LOG bytes or upstream files.
- Errata references exact original line hashes, full original log byte count and prefix digest; verification rechecks source bytes and independently reconstructs the decision.
- RECONCILED requires independent board SOLVED events, valid upstream manifests, ordered file mtimes and bounded board-to-file skew. Missing/contradictory/clock-skew evidence fails closed.
- Board hash chain does not authenticate wall-clock time or actor identity. Filesystem mtimes are not trusted time.
- Audit redacts secret-like field names and chains events with SHA-256; local privileged actors can rewrite it.
- No execution/release authority or capability is implemented.
