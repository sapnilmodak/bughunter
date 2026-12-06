/** Row model for the AI/ML inventory form. Field names match the validator in the SSDLC service. */
export interface InventoryRow {
  framework: string;
  version: string;
  artifact_sha256: string;
  training_data_source: string;
  prompt_injection_test: boolean;
  access_control_test: boolean;
  drift_monitoring: boolean;
}

/** Frameworks the server recognises (case-insensitive). */
export const SUPPORTED_FRAMEWORKS = [
  'PyTorch',
  'TensorFlow',
  'Keras',
  'Hugging Face',
  'Transformers',
  'scikit-learn',
  'ONNX',
  'LangChain',
];

export const emptyRow = (): InventoryRow => ({
  framework: '',
  version: '',
  artifact_sha256: '',
  training_data_source: '',
  prompt_injection_test: false,
  access_control_test: false,
  drift_monitoring: false,
});

const text = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '');

/** Prefill from the stored inventory; unknown keys of an item are preserved on submit. */
export function toRows(stored: Array<Record<string, unknown>> | undefined): Array<InventoryRow & Record<string, unknown>> {
  return (stored || []).map((item) => ({
    ...item,
    framework: text(item.framework) || text(item.name),
    version: text(item.version),
    artifact_sha256: text(item.artifact_sha256),
    training_data_source: text(item.training_data_source),
    prompt_injection_test: Boolean(item.prompt_injection_test),
    access_control_test: Boolean(item.access_control_test),
    drift_monitoring: Boolean(item.drift_monitoring),
  }));
}

/** Append detected frameworks that are not listed yet, replacing the untouched blank starter row. */
export function addSuggestions(
  rows: Array<InventoryRow & Record<string, unknown>>,
  suggestions: Array<Record<string, unknown>>,
): Array<InventoryRow & Record<string, unknown>> {
  const kept = rows.filter((r) => r.framework.trim() || r.version.trim() || r.artifact_sha256.trim() || r.training_data_source.trim());
  const listed = new Set(kept.map((r) => r.framework.trim().toLowerCase()));
  const added = toRows(suggestions).filter((r) => !listed.has(r.framework.trim().toLowerCase()));
  return added.length ? [...kept, ...added] : rows;
}

export function isSha256(value: string): boolean {
  return /^[0-9a-f]{64}$/i.test(value.trim());
}

/** Reasons the form will not submit. The server only checks the hash length, so the format is checked here. */
export function inventoryProblems(rows: InventoryRow[]): string[] {
  if (!rows.length) return ['Add at least one framework or model.'];
  const problems: string[] = [];
  rows.forEach((row, i) => {
    if (!row.framework.trim()) problems.push(`Row ${i + 1}: framework is required.`);
    if (row.artifact_sha256.trim() && !isSha256(row.artifact_sha256)) {
      problems.push(`Row ${i + 1}: artifact SHA-256 must be 64 hexadecimal characters.`);
    }
  });
  return problems;
}
