import { describe, expect, it } from 'vitest';
import { addEntry, HISTORY_LIMIT, parseHistory, toEntry, type DiffHistoryEntry } from './history';

const entry = (id: string): DiffHistoryEntry => ({
  diff_id: id,
  scan_type: 'sast',
  baseline_scan_id: 'a',
  current_scan_id: 'b',
  newly: 0,
  fixed: 0,
  seen_at: 1,
});

describe('scan diff history', () => {
  it('moves a re-opened diff to the front without duplicating it', () => {
    expect(addEntry([entry('1'), entry('2')], entry('2')).map((e) => e.diff_id)).toEqual(['2', '1']);
  });

  it('is bounded', () => {
    let list: DiffHistoryEntry[] = [];
    for (let i = 0; i < HISTORY_LIMIT + 5; i += 1) list = addEntry(list, entry(String(i)));
    expect(list).toHaveLength(HISTORY_LIMIT);
  });

  it('tolerates corrupt storage', () => {
    expect(parseHistory('{oops')).toEqual([]);
    expect(parseHistory('{"a":1}')).toEqual([]);
    expect(parseHistory('[null, {"diff_id": 1}]')).toEqual([]);
  });

  it('records nothing for an uncached result', () => {
    expect(toEntry({ diff_id: null } as never, 1)).toBeNull();
  });
});
