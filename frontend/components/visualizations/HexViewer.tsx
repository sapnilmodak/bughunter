'use client';

import '@/components/features/analysis-kit/analysis.css';
import { useMemo, useState } from 'react';
import { formatAddress } from '@/lib/utils/formatters';
import { CopyButton } from '@/components/features/scans/TriageKit';

interface Highlight {
  start: number;
  end: number;
  color: string;
  label?: string;
}

interface HexViewerProps {
  data: Uint8Array;
  offset?: number;
  length?: number;
  onAddressClick?: (address: number) => void;
  highlights?: Highlight[];
  title?: string;
  /** When set, `data` is the region itself: bytes are read from 0 and labelled from this address. */
  baseAddress?: number;
}

export function HexViewer({
  data,
  offset = 0,
  length = 256,
  onAddressClick,
  highlights = [],
  title = 'Hex dump',
  baseAddress,
}: HexViewerProps) {
  const [selectedAddress, setSelectedAddress] = useState<number | null>(null);
  const sliceStart = baseAddress !== undefined ? 0 : offset;
  const labelBase = baseAddress ?? offset;

  const bytes = useMemo(() => {
    const end = Math.min(sliceStart + length, data.length);
    return Array.from(data.slice(sliceStart, end));
  }, [data, sliceStart, length]);

  const getHighlight = (index: number): Highlight | undefined => {
    const address = labelBase + index;
    return highlights.find((h) => address >= h.start && address <= h.end);
  };

  const bytesPerRow = 16;
  const rows = Math.ceil(bytes.length / bytesPerRow);
  const asciiOf = (row: number[]) =>
    row.map((byte) => (byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.')).join('');

  const plain = Array.from({ length: rows })
    .map((_, r) => {
      const row = bytes.slice(r * bytesPerRow, r * bytesPerRow + bytesPerRow);
      return `${formatAddress(labelBase + r * bytesPerRow)}  ${row.map((b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(47)}  ${asciiOf(row)}`;
    })
    .join('\n');

  return (
    <div className="an-code">
      <div className="an-code-head">
        <span className="an-code-title">
          {title}
          <span className="tz-tag">{bytes.length.toLocaleString()} bytes</span>
        </span>
        <CopyButton text={plain} label="Copy dump" />
      </div>
      <div className="an-code-scroll">
        {Array.from({ length: rows }).map((_, rowIndex) => {
          const rowStart = rowIndex * bytesPerRow;
          const rowBytes = bytes.slice(rowStart, rowStart + bytesPerRow);
          const rowAddress = labelBase + rowStart;
          return (
            <div key={rowIndex} className="an-hex">
              <span className="an-gutter">{rowIndex + 1}</span>
              <span
                className="off"
                onClick={() => {
                  setSelectedAddress(rowAddress);
                  onAddressClick?.(rowAddress);
                }}
              >
                {formatAddress(rowAddress)}
              </span>
              <span className="bytes">
                {rowBytes.map((byte, byteIndex) => {
                  const address = rowAddress + byteIndex;
                  const highlight = getHighlight(rowStart + byteIndex);
                  const isSelected = selectedAddress === address;
                  return (
                    <span
                      key={byteIndex}
                      className={isSelected ? 'is-sel' : undefined}
                      style={highlight ? { backgroundColor: `${highlight.color}40` } : undefined}
                      onClick={() => {
                        setSelectedAddress(address);
                        onAddressClick?.(address);
                      }}
                      title={highlight?.label || formatAddress(address)}
                    >
                      {byte.toString(16).padStart(2, '0').toUpperCase()}
                    </span>
                  );
                })}
              </span>
              <span className="ascii">{asciiOf(rowBytes)}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
