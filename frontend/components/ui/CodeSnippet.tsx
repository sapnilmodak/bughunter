'use client';

import { tokenizeSnippet } from '@/lib/utils/codeHighlight';

interface CodeSnippetProps {
  snippet: string;
  className?: string;
}

export function CodeSnippet({ snippet, className = '' }: CodeSnippetProps) {
  if (!snippet) {
    return <span className="text-text-secondary">-</span>;
  }

  const tokens = tokenizeSnippet(snippet);

  return (
    <code className={`font-code whitespace-pre-wrap break-all ${className}`}>
      {tokens.map((token, idx) => (
        <span key={idx} className={token.className}>
          {token.text}
        </span>
      ))}
    </code>
  );
}
