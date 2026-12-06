import { describe, expect, it } from 'vitest';
import { SECTION_IDS, defaultSections, layoutPayload, move, nextRow, normalizeSections, reorderWidgets, widgetKind, clampWidth, type Widget } from './layout';

const widget = (id: string, y: number, shared = false): Widget => ({
  widget_id: id,
  widget_type: 'stat',
  title: id,
  config: { metric: 'total_scans' },
  position: { x: 0, y, w: 4, h: 3 },
  enabled: true,
  shared,
});

describe('dashboard layout', () => {
  it('falls back to every section visible for the server default', () => {
    expect(normalizeSections({ columns: 12, widgets: [] })).toEqual(defaultSections());
    expect(normalizeSections(undefined)).toEqual(defaultSections());
  });

  it('keeps saved order and visibility, drops unknown ids and appends new sections', () => {
    const result = normalizeSections({ sections: [{ id: 'activity', visible: false }, { id: 'bogus' }, { id: 'activity' }, { id: 'kpis' }] });
    expect(result.slice(0, 2)).toEqual([{ id: 'activity', visible: false }, { id: 'kpis', visible: true }]);
    expect(result).toHaveLength(SECTION_IDS.length);
  });

  it('round trips its own payload and reads the older wrapped form', () => {
    const sections = move(defaultSections(), 0, 1);
    expect(normalizeSections(layoutPayload(sections))).toEqual(sections);
    expect(normalizeSections({ layout: layoutPayload(sections) })).toEqual(sections);
  });

  it('does not move past either end', () => {
    expect(move([1, 2], 0, -1)).toEqual([1, 2]);
    expect(move([1, 2], 1, 1)).toEqual([1, 2]);
  });

  it('reorders only owned widgets and returns just the changed positions', () => {
    const list = [widget('s', 0, true), widget('a', 0), widget('b', 1), widget('c', 2)];
    expect(reorderWidgets(list, 'c', -1).map((u) => [u.widget_id, u.position.y])).toEqual([['c', 1], ['b', 2]]);
    expect(reorderWidgets(list, 'a', -1)).toEqual([]);
    expect(reorderWidgets(list, 's', 1)).toEqual([]);
  });

  it('appends after the last row and clamps widths', () => {
    expect(nextRow([])).toBe(0);
    expect(nextRow([widget('a', 4)])).toBe(5);
    expect(clampWidth(99)).toBe(12);
    expect(clampWidth('bad')).toBe(4);
  });

  it('recognises only widgets it can render', () => {
    expect(widgetKind(widget('a', 0))?.key).toBe('stat:total_scans');
    expect(widgetKind({ widget_type: 'chart', config: {} })).toBeNull();
  });
});
