/**
 * Lightweight, dependency-free snippet tokenizer for coloring short
 * single-line code snippets. Not a real per-language parser - approximate
 * keyword/string/comment/number highlighting good enough for a ~200-char
 * finding snippet, not a full code editor.
 */

export interface CodeToken {
  text: string;
  className: string;
}

const KEYWORDS = new Set([
  'def', 'class', 'function', 'const', 'let', 'var', 'if', 'else', 'elif',
  'return', 'import', 'from', 'export', 'async', 'await', 'for', 'while',
  'try', 'except', 'catch', 'finally', 'raise', 'throw', 'new', 'this',
  'self', 'None', 'null', 'undefined', 'True', 'False', 'true', 'false',
  'pass', 'break', 'continue', 'yield', 'lambda', 'public', 'private',
  'static', 'interface', 'type', 'struct', 'fn', 'func', 'package',
]);

// Combined regex: strings, comments, numbers - matched in one pass so
// spans never overlap. Keywords are detected separately per identifier.
const TOKEN_RE =
  /("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|(\/\/.*$|#.*$)|(\b\d+\.?\d*\b)|(\b[A-Za-z_$][A-Za-z0-9_$]*\b)/gm;

export function tokenizeSnippet(snippet: string): CodeToken[] {
  if (!snippet) return [];

  const tokens: CodeToken[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  TOKEN_RE.lastIndex = 0;
  while ((match = TOKEN_RE.exec(snippet)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ text: snippet.slice(lastIndex, match.index), className: 'text-text-primary' });
    }

    const [full, str, comment, number, identifier] = match;
    if (str) {
      tokens.push({ text: str, className: 'text-emerald-300' });
    } else if (comment) {
      tokens.push({ text: comment, className: 'text-text-secondary italic' });
    } else if (number) {
      tokens.push({ text: number, className: 'text-amber-300' });
    } else if (identifier) {
      tokens.push({
        text: identifier,
        className: KEYWORDS.has(identifier) ? 'text-neon-cyan font-medium' : 'text-text-primary',
      });
    } else {
      tokens.push({ text: full, className: 'text-text-primary' });
    }

    lastIndex = match.index + full.length;
  }

  if (lastIndex < snippet.length) {
    tokens.push({ text: snippet.slice(lastIndex), className: 'text-text-primary' });
  }

  return tokens;
}
