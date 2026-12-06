"""Phase 6 / 4D: a real, isolated execution engine for Purple Team validation scenarios that cite an approved Phase 4C validation module (`module_ref`).

Nothing new is invented here: the module's manifest still selects one of the reviewed platform adapters already defined in `siorf.validation.adapters`, exactly as Phase 4C's own
in-process runner (`siorf.validation.engine.EngineMixin.run_item`) executes them. What this adds is a second, hardened execution path for the adapters that touch the network
(`tls-configuration-check`, `http-security-headers-check`): instead of running on the API host process, they run inside a disposable, locked-down Docker container, following the
same hardening discipline `siorf/binary_analysis/sandbox/runner.py` already uses and this platform already trusts. Adapters that do no I/O at all (`software-version-check`,
`asset-configuration-check`) keep running in-process: containerising pure computation over already-collected data adds latency, not safety.

See `docs/phase6/PHASE_6_4D_EXECUTION_ENGINE.md` for exactly what is and is not sandboxed, and the honest limits of the egress control."""
