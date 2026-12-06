import { describe, expect, it } from 'vitest';
import { checkCron, parseTemplateConfig } from './forms';

describe('report form checks', () => {
  it('accepts only JSON objects as template configuration', () => {
    expect(parseTemplateConfig('')).toEqual({});
    expect(parseTemplateConfig('{"a":1}')).toEqual({ a: 1 });
    expect(() => parseTemplateConfig('[1]')).toThrow();
    expect(() => parseTemplateConfig('{')).toThrow();
  });

  it('requires five cron fields', () => {
    expect(checkCron(' 0  9 * * 1 ')).toBe('0 9 * * 1');
    expect(() => checkCron('daily')).toThrow();
  });
});
