"""Read-only identity collectors. Each exposes `collect(payload) -> Bundle` (the parser, fully testable) and, where a live API exists,
`fetch_live(...) -> payload` (the single read-only call that produces the same document the parser consumes)."""
