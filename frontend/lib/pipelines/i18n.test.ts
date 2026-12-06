import { describe, expect, it } from 'vitest';
import { HAS_JA, STEP_TEXT, translate } from './i18n';
import { CHECK_NAMES, DEPTHS, GOALS, POLICY, adviceFor, practiceRun, readRun } from './guided';

describe('pipeline languages', () => {
  it('has Japanese for every step name and description', () => {
    for (const step of Object.values(STEP_TEXT)) {
      expect([step.name, HAS_JA(step.name)]).toEqual([step.name, true]);
      expect([step.does, HAS_JA(step.does)]).toEqual([step.does, true]);
    }
  });

  it('has Japanese for every sentence the easy mode builds from its own data', () => {
    const sentences = [
      ...GOALS.flatMap((g) => [g.title, g.promise, g.input.label, g.input.help]),
      ...DEPTHS.flatMap((d) => [d.title, d.help]),
      ...Object.values(POLICY).map((p) => p.text),
      ...Object.values(CHECK_NAMES),
      ...['secrets', 'sca', 'sast', 'code_audit', 'cspm', 'container', 'web_scan', 'mobile', 'other']
        .flatMap((s) => [adviceFor(s).means, ...adviceFor(s).fix]),
      ...(['running', 'cancelled'] as const).flatMap((status) => {
        const reading = readRun({ ...practiceRun(), status, verdict: null });
        return [reading.headline, reading.explanation];
      }),
      ...(['passed', 'failed', 'inconclusive', null] as const).flatMap((verdict) => {
        const reading = readRun({ ...practiceRun(), verdict });
        return reading.outcome === 'blocked' ? [reading.headline] : [reading.headline, reading.explanation];
      }),
    ];
    expect(sentences.filter((s) => !HAS_JA(s))).toEqual([]);
  });

  it('fills values in and falls back to English', () => {
    expect(translate('en', '{n} serious', { n: 2 })).toBe('2 serious');
    expect(translate('ja', '{n} serious', { n: 2 })).toBe('重大 2件');
    expect(translate('ja', 'A message from the server')).toBe('A message from the server');
  });
});
