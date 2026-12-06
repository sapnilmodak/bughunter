'use client';

import '@/components/features/analysis-kit/analysis.css';
import { Instruction } from '@/types';
import { formatAddress } from '@/lib/utils/formatters';
import { CopyButton } from '@/components/features/scans/TriageKit';

interface Highlight {
  address: number;
  color: string;
  label?: string;
}

interface DisassemblyViewerProps {
  instructions: Instruction[];
  onInstructionClick?: (instruction: Instruction) => void;
  highlights?: Highlight[];
  bookmarks?: number[];
  /** Line number of the first instruction (for paged listings). */
  startLine?: number;
  title?: string;
}

export function DisassemblyViewer({
  instructions,
  onInstructionClick,
  highlights = [],
  bookmarks = [],
  startLine = 1,
  title = 'Disassembly',
}: DisassemblyViewerProps) {
  const getHighlight = (address: number): Highlight | undefined => highlights.find((h) => h.address === address);
  const isBookmarked = (address: number): boolean => bookmarks.includes(address);

  if (!instructions || instructions.length === 0) {
    return (
      <div className="tz-empty">
        <h3>No instructions</h3>
        <p>No disassembled instructions available to display.</p>
      </div>
    );
  }

  const opsOf = (instruction: Instruction): string[] =>
    Array.isArray(instruction.operands) ? instruction.operands : instruction.operands ? [String(instruction.operands)] : [];

  const plain = instructions
    .filter(Boolean)
    .map((i) => `${formatAddress(i.address)}\t${i.bytes || ''}\t${i.mnemonic || ''} ${opsOf(i).join(', ')}`.trimEnd())
    .join('\n');

  return (
    <div className="an-code">
      <div className="an-code-head">
        <span className="an-code-title">
          {title}
          <span className="tz-tag">{instructions.length} lines</span>
        </span>
        <CopyButton text={plain} label="Copy listing" />
      </div>
      <div className="an-code-scroll">
        <div className="an-ins-cols" aria-hidden>
          <span>#</span>
          <span>Address</span>
          <span>Bytes</span>
          <span>Mnemonic</span>
          <span>Operands</span>
        </div>
        {instructions.map((instruction, index) => {
          if (!instruction) return null;
          const highlight = getHighlight(instruction.address);
          const bookmarked = isBookmarked(instruction.address);
          const operands = opsOf(instruction);
          return (
            <div
              key={`${instruction.address}-${index}`}
              className={`an-line${highlight ? ' is-hl' : ''}${onInstructionClick ? ' is-clickable' : ''}`}
              style={{ gridTemplateColumns: '48px minmax(0,1fr)' }}
              onClick={() => onInstructionClick?.(instruction)}
            >
              <span className="an-gutter">{startLine + index}</span>
              <span className="an-ins" style={{ gridTemplateColumns: '112px 172px 84px minmax(0,1fr)' }}>
                <span className="addr">
                  {bookmarked ? '* ' : ''}
                  {formatAddress(instruction.address)}
                </span>
                <span className="bytes" title={instruction.bytes || ''}>
                  {instruction.bytes || ''}
                </span>
                <span className="mn">{instruction.mnemonic || ''}</span>
                <span className="ops">
                  {operands.join(', ')}
                  {highlight?.label && <span className="note">{highlight.label}</span>}
                </span>
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
