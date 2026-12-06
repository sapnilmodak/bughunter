# SomaUDF + Anaveshak Documentation

This folder captures the SomaUDF material that should be considered when
planning the Anaveshak visual workflow and security graph work.

## Files

- `anaveshak-somaudf-xyflow-implementation-guide.md`
  - Full implementation blueprint for integrating SomaUDF/XYFlow concepts into
    Anaveshak.
  - Treat this as a roadmap and architecture brief, not as proof that the
    current product already implements every listed capability.

- `somaudf-codebase-summary.md`
  - Codebase-based explanation of SomaUDF, including its frontend, backend,
    component system, XYFlow usage, MCP support, runtime model, and security
    limitations.
  - Use this as the factual baseline before adapting SomaUDF patterns.

## Related Evidence

- `../evidence/hackerone-draft-scan_1784742570959.md`
  - Raw scan-generated HackerOne draft.
  - Keep it as internal evidence only until each finding is manually
    reproduced and cleaned up.
  - Do not submit it directly as a final bug bounty report.

## Integration Guidance

For project planning, prefer this order:

1. Read `somaudf-codebase-summary.md` to understand what SomaUDF already is.
2. Use `anaveshak-somaudf-xyflow-implementation-guide.md` as the Anaveshak
   target design.
3. Convert the guide into tracked implementation issues, milestones, schemas,
   adapters, and tests.
4. Keep scanner drafts separate from product architecture docs.
