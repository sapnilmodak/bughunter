'use client';

import { Block, Tag } from '@/components/features/scanner/ScannerKit';
import { downloadText } from '@/components/features/workbench-tools/ui';
import type { ScannerEvidenceAssessment } from '@/types';

const labels = {
  evidence_captured: 'Scanner evidence',
  signal_only: 'Needs evidence',
  imported_signal: 'Imported signal',
} satisfies Record<ScannerEvidenceAssessment['status'], string>;

export function ScannerEvidence({ assessment }: { assessment?: ScannerEvidenceAssessment }) {
  if (!assessment) return null;
  const filename = `evidence-${assessment.finding_ref.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 120)}.json`;
  return (
    <Block label={assessment.title}>
      <div className="tz-group">
        <Tag>{labels[assessment.status]}</Tag>
        <span className="tz-muted">{assessment.source}</span>
      </div>
      <p>{assessment.summary}</p>
      <dl className="sk-detail-grid">
        {Object.entries(assessment.facts).map(([label, value]) => (
          <div key={label}><dt>{label}</dt><dd className="sk-file break-words">{value}</dd></div>
        ))}
      </dl>
      <p>{assessment.next_step}</p>
      <button type="button" className="tz-btn" onClick={() => downloadText(filename, JSON.stringify(assessment, null, 2), 'application/json')}>
        Export Evidence
      </button>
    </Block>
  );
}
