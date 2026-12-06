/** Parse a user-entered address: "0x401000", "401000h" or plain decimal. Returns null when invalid. */
export function parseAddress(input: string | null | undefined): number | null {
  const raw = (input ?? '').trim().toLowerCase();
  if (!raw) return null;
  let n: number;
  if (raw.startsWith('0x')) n = parseInt(raw.slice(2), 16);
  else if (raw.endsWith('h')) n = parseInt(raw.slice(0, -1), 16);
  else if (/^[0-9]+$/.test(raw)) n = parseInt(raw, 10);
  else if (/^[0-9a-f]+$/.test(raw)) n = parseInt(raw, 16);
  else return null;
  return Number.isFinite(n) && n >= 0 ? n : null;
}

/** Normalise an address in any wire shape (number, "0x..", decimal string) to a hex label. */
export function hexAddr(value: unknown): string {
  if (typeof value === 'number' && Number.isFinite(value)) return '0x' + value.toString(16);
  if (typeof value === 'string') {
    const v = value.trim();
    if (!v) return '-';
    if (/^0x[0-9a-f]+$/i.test(v)) return v.toLowerCase();
    if (/^[0-9]+$/.test(v)) return '0x' + parseInt(v, 10).toString(16);
    return v;
  }
  return '-';
}

/** Render an arbitrary operands payload as a short single line. */
export function operandText(operands: unknown): string {
  if (operands == null) return '';
  if (typeof operands === 'string') return operands;
  if (Array.isArray(operands)) {
    return operands
      .map((o) => {
        if (o == null) return '';
        if (typeof o === 'string') return o;
        if (typeof o === 'object') {
          const r = o as Record<string, unknown>;
          if (typeof r.text === 'string') return r.text;
          if (typeof r.value === 'number') return '0x' + r.value.toString(16);
          if (r.value != null) return String(r.value);
          return JSON.stringify(o);
        }
        return String(o);
      })
      .filter(Boolean)
      .join(', ');
  }
  try {
    return JSON.stringify(operands);
  } catch {
    return String(operands);
  }
}

export function saveBlob(blob: Blob, filename: string) {
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}
