'use client';

import { ConsoleHeader } from '@/components/console';
import { useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { useUIStore } from '@/lib/store/uiStore';
import { Code, Upload } from 'lucide-react';
import { Callout, Card, CopyButton, ErrorBlock, errMsg } from '@/components/features/analysis-kit';
import { formatFileSize } from '@/lib/utils/formatters';

const ARCHITECTURES = ['auto', 'x64', 'x86', 'arm', 'arm64'];

/**
 * Standalone direct-upload disassembler: POST /binary-analysis/disassemble and
 * /binary-analysis/disassemble/range. Neither creates a stored analysis record -
 * the file is disassembled in-memory on the server and discarded. Requires
 * scans:create (same gate as starting any analysis).
 */
export default function DisassembleToolPage() {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const addToast = useUIStore((s) => s.addToast);
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<'full' | 'range'>('full');
  const [architecture, setArchitecture] = useState('auto');
  const [address, setAddress] = useState('0');
  const [limit, setLimit] = useState('1000');
  const [startAddress, setStartAddress] = useState('0');
  const [endAddress, setEndAddress] = useState('0x100');

  const parseAddr = (v: string) => {
    const trimmed = v.trim();
    if (!trimmed) return 0;
    return trimmed.toLowerCase().startsWith('0x') ? parseInt(trimmed, 16) : parseInt(trimmed, 10);
  };

  const fullMutation = useMutation({
    mutationFn: () => {
      if (!file) throw new Error('Choose a file first');
      return binaryAnalysisApi.disassembleDirect(file, {
        address: parseAddr(address),
        limit: parseInt(limit, 10) || 1000,
        architecture,
      });
    },
    onSuccess: () => addToast('Disassembly complete', 'success'),
    onError: (e: unknown) => addToast(e instanceof Error ? e.message : errMsg(e, 'Disassembly failed'), 'error'),
  });

  const rangeMutation = useMutation({
    mutationFn: () => {
      if (!file) throw new Error('Choose a file first');
      const start = parseAddr(startAddress);
      const end = parseAddr(endAddress);
      return binaryAnalysisApi.disassembleRange(file, start, end, architecture);
    },
    onSuccess: () => addToast('Range disassembly complete', 'success'),
    onError: (e: unknown) => addToast(e instanceof Error ? e.message : errMsg(e, 'Range disassembly failed'), 'error'),
  });

  const result = mode === 'full' ? fullMutation.data : rangeMutation.data;
  const activeMutation = mode === 'full' ? fullMutation : rangeMutation;

  const resultText = result
    ? result.instructions
        .map((inst) => `${inst.address}  ${inst.bytes.padEnd(20)}  ${inst.mnemonic} ${Array.isArray(inst.operands) ? inst.operands.join(', ') : inst.operands ?? ''}`)
        .join('\n')
    : '';

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Analysis', 'Binary', 'Disassemble']}
        title="Direct Disassembler"
        icon={Code}
        subtitle="Disassemble an uploaded file directly - no analysis record is created or stored."
      />

      <Callout tone="amber">
        The file is disassembled in memory on the server for this request only; it is not saved as an analysis.
      </Callout>

      <Card title="File" icon={Upload}>
        <div
          className={`an-drop${file ? ' is-file' : ''}`}
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            const f = e.dataTransfer.files[0];
            if (f) setFile(f);
          }}
        >
          {file ? (
            <>
              <Code className="big" />
              <p className="title">{file.name}</p>
              <p className="tz-muted">{formatFileSize(file.size)}</p>
              <button type="button" className="tz-btn" onClick={() => setFile(null)}>Remove</button>
            </>
          ) : (
            <>
              <Upload className="big" />
              <p className="title">Drag and drop a binary file here</p>
              <p className="tz-muted">or</p>
              <button type="button" className="tz-btn" onClick={() => fileInputRef.current?.click()}>Browse Files</button>
              <input ref={fileInputRef} type="file" className="hidden" onChange={(e) => setFile(e.target.files?.[0] || null)} />
            </>
          )}
        </div>
      </Card>

      <Card title="Options" icon={Code}>
        <div className="an-row" style={{ marginBottom: 12 }}>
          <button type="button" className="tz-btn" data-tone={mode === 'full' ? 'primary' : undefined} onClick={() => setMode('full')}>
            From address
          </button>
          <button type="button" className="tz-btn" data-tone={mode === 'range' ? 'primary' : undefined} onClick={() => setMode('range')}>
            Address range
          </button>
        </div>

        <div className="an-row" style={{ alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <label className="tz-field" style={{ margin: 0, minWidth: 140 }}>
            <span>Architecture</span>
            <select value={architecture} onChange={(e) => setArchitecture(e.target.value)}>
              {ARCHITECTURES.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </label>

          {mode === 'full' ? (
            <>
              <label className="tz-field" style={{ margin: 0, minWidth: 140 }}>
                <span>Start address</span>
                <input value={address} onChange={(e) => setAddress(e.target.value)} className="tz-mono" placeholder="0 or 0x1000" />
              </label>
              <label className="tz-field" style={{ margin: 0, minWidth: 120 }}>
                <span>Max instructions</span>
                <input value={limit} onChange={(e) => setLimit(e.target.value)} className="tz-mono" />
              </label>
            </>
          ) : (
            <>
              <label className="tz-field" style={{ margin: 0, minWidth: 140 }}>
                <span>Start address</span>
                <input value={startAddress} onChange={(e) => setStartAddress(e.target.value)} className="tz-mono" />
              </label>
              <label className="tz-field" style={{ margin: 0, minWidth: 140 }}>
                <span>End address</span>
                <input value={endAddress} onChange={(e) => setEndAddress(e.target.value)} className="tz-mono" />
              </label>
            </>
          )}

          <button
            type="button"
            className="tz-btn"
            data-tone="primary"
            disabled={!file || activeMutation.isPending}
            onClick={() => activeMutation.mutate()}
          >
            {activeMutation.isPending ? 'Disassembling…' : 'Disassemble'}
          </button>
        </div>

        {activeMutation.isError && (
          <ErrorBlock
            title="Disassembly failed"
            message={activeMutation.error instanceof Error ? activeMutation.error.message : errMsg(activeMutation.error, 'Request failed')}
          />
        )}
      </Card>

      {result && (
        <Card
          title={`Result (${result.count} instruction(s), ${result.architecture} / ${result.format})`}
          icon={Code}
          aside={<CopyButton text={resultText} />}
        >
          <div className="tz-code" style={{ maxHeight: 520, overflow: 'auto' }}>
            <pre>{resultText || 'No instructions returned.'}</pre>
          </div>
        </Card>
      )}
    </div>
  );
}
