import { describe, expect, it } from 'vitest';
import {
  errorText, isPlatformAdmin, isPluginFileName, mergeScanConfig, normalizeExtension, parseJsonObject, safePreview,
  withoutBlankSecret,
} from './areaLogic';

describe('safePreview', () => {
  it('renders base64 images and text only', () => {
    expect(safePreview({ preview_type: 'image', preview_data: 'aGVsbG8=' })).toEqual({ kind: 'image', src: 'data:image/png;base64,aGVsbG8=' });
    expect(safePreview({ preview_type: 'text', preview_data: '<script>x</script>' })).toEqual({ kind: 'text', text: '<script>x</script>' });
  });
  it('refuses anything that is not clean base64, and pdf/unknown types', () => {
    expect(safePreview({ preview_type: 'image', preview_data: '"><svg onload=1>' }).kind).toBe('unavailable');
    expect(safePreview({ preview_type: 'pdf', preview_data: 'placeholder' }).kind).toBe('unavailable');
    expect(safePreview({ preview_type: null, preview_data: null }).kind).toBe('unavailable');
  });
});

describe('isPluginFileName', () => {
  it('accepts relative .py names', () => {
    expect(isPluginFileName('my_plugin.py')).toBe(true);
    expect(isPluginFileName('sub/p.py')).toBe(true);
  });
  it('rejects traversal, absolute paths and other files', () => {
    for (const bad of ['../x.py', 'a/../../x.py', '/etc/x.py', 'C:\\x.py', '\\\\host\\x.py', 'x.so', 'os']) {
      expect(isPluginFileName(bad)).toBe(false);
    }
  });
});

describe('helpers', () => {
  it('uses the plugin name as the id', () => {
    expect(normalizeExtension({ name: 'Foo' }).extension_id).toBe('Foo');
  });
  it('parses only JSON objects', () => {
    expect(parseJsonObject('{"a":1}')).toEqual({ value: { a: 1 } });
    expect(parseJsonObject('')).toEqual({ value: {} });
    expect('error' in parseJsonObject('[1]')).toBe(true);
    expect('error' in parseJsonObject('{')).toBe(true);
  });
  it('drops a blank webhook secret but keeps a new one', () => {
    expect(withoutBlankSecret({ url: 'u', secret: '' })).toEqual({ url: 'u' });
    expect(withoutBlankSecret({ secret: 's' })).toEqual({ secret: 's' });
  });
  it('keeps hidden scan_config keys on edit', () => {
    expect(mergeScanConfig({ target: 'a', depth: 2, config: { k: 1 } }, { target: 'b', config: {} }))
      .toEqual({ target: 'b', depth: 2, config: { k: 1 } });
  });
  it('reads server messages and admin status', () => {
    expect(errorText({ message: 'Nope' })).toBe('Nope');
    expect(errorText(undefined, 'x')).toBe('x');
    expect(isPlatformAdmin({ role: 'operator', permissions: [] })).toBe(false);
    expect(isPlatformAdmin({ role: 'admin' })).toBe(true);
  });
});
