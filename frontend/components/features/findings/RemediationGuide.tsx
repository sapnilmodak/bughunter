'use client';

import { useState } from 'react';
import { CheckCircle2, Circle, Wrench } from 'lucide-react';
import { Card } from '@/components/features/scans/TriageKit';

interface RemediationStep {
  step: number;
  title: string;
  description: string;
  code?: string;
  completed?: boolean;
}

interface RemediationGuideProps {
  steps: RemediationStep[];
  onStepComplete?: (stepNumber: number) => void;
}

export function RemediationGuide({ steps, onStepComplete }: RemediationGuideProps) {
  const [completedSteps, setCompletedSteps] = useState<Set<number>>(
    new Set(steps.filter((s) => s.completed).map((s) => s.step))
  );

  const handleStepToggle = (stepNumber: number) => {
    const next = new Set(completedSteps);
    if (next.has(stepNumber)) next.delete(stepNumber);
    else next.add(stepNumber);
    setCompletedSteps(next);
    onStepComplete?.(stepNumber);
  };

  return (
    <Card
      title="Remediation Guide"
      icon={Wrench}
      aside={
        <span className="tz-muted" style={{ fontSize: 12 }}>
          {completedSteps.size}/{steps.length} done
        </span>
      }
      bodyClass=""
    >
      {steps.map((step) => {
        const done = completedSteps.has(step.step);
        return (
          <div key={step.step} className="tz-list-row" style={{ alignItems: 'flex-start', opacity: done ? 0.6 : 1 }}>
            <button
              type="button"
              className="tz-icon-btn"
              onClick={() => handleStepToggle(step.step)}
              aria-pressed={done}
              aria-label={`Mark step ${step.step} ${done ? 'not done' : 'done'}`}
              style={{ flex: 'none', marginTop: -2 }}
            >
              {done ? <CheckCircle2 style={{ color: 'var(--green)' }} /> : <Circle />}
            </button>
            <div style={{ minWidth: 0, flex: 1 }}>
              <div style={{ fontSize: 11, fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' }} className="tz-muted">
                Step {step.step}
              </div>
              <p className="tz-lead" style={{ marginTop: 2, textDecoration: done ? 'line-through' : undefined }}>
                {step.description}
              </p>
              {step.code && (
                <div className="tz-code" style={{ marginTop: 8 }}>
                  <pre>{step.code}</pre>
                </div>
              )}
            </div>
          </div>
        );
      })}
    </Card>
  );
}
