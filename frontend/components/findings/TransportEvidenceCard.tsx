import { GlassCard } from '@/components/ui/GlassCard';
import { HolographicBadge } from '@/components/ui/HolographicBadge';
import type { TransportEvidenceAssessment } from '@/types';

const statusLabels: Record<TransportEvidenceAssessment['status'], string> = {
  signal_only: 'Needs evidence',
  https_redirect_observed: 'HTTPS redirect observed',
  evidence_confirmed: 'Evidence captured',
  inconclusive: 'Inconclusive',
};

export function TransportEvidenceCard({ assessment }: { assessment: TransportEvidenceAssessment }) {
  const facts = Object.entries(assessment.facts);

  return (
    <section id="scanner-evidence" aria-labelledby="scanner-evidence-title" className="scroll-mt-24">
      <GlassCard className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="scanner-evidence-title" className="text-xl font-heading text-text-primary">{assessment.title} evidence</h2>
          <HolographicBadge
            label={statusLabels[assessment.status]}
            variant="custom"
            color={assessment.status === 'evidence_confirmed' ? '#34d399' : '#fb923c'}
          />
        </div>
        <dl className="grid gap-3 text-sm sm:grid-cols-2">
          <div>
            <dt className="text-text-secondary">Source</dt>
            <dd className="text-text-primary">{assessment.source}</dd>
          </div>
          {facts.map(([name, value]) => (
            <div key={name}>
              <dt className="text-text-secondary">{name}</dt>
              <dd className="font-code text-text-primary break-words">{value}</dd>
            </div>
          ))}
        </dl>
        <div className="rounded-lg border border-veil/10 bg-veil/5 p-3 text-sm">
          <h3 className="font-medium text-text-primary">Analyst review</h3>
          <p className="mt-1 text-text-secondary">{assessment.next_step}</p>
          <a className="mt-2 inline-block text-accent underline" href="#finding-workflow">Open finding workflow</a>
        </div>
      </GlassCard>
    </section>
  );
}
