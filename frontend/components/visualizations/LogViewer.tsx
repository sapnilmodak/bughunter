'use client';

import { useEffect, useRef, useState } from 'react';
import { cn } from '@/lib/utils';
import { renderText } from '@/lib/utils/formatters';

interface LogEntry {
  timestamp: string;
  level: 'debug' | 'info' | 'warning' | 'error' | 'critical';
  message: string;
  source?: string;
}

interface LogViewerProps {
  logs: LogEntry[];
  autoScroll?: boolean;
  maxHeight?: number;
  className?: string;
}

const levelColors = {
  debug: 'text-text-muted',
  info: 'text-neon-cyan',
  warning: 'text-warning',
  error: 'text-error',
  critical: 'text-error',
};

const levelBgColors = {
  debug: 'bg-veil/5',
  info: 'bg-neon-cyan/10',
  warning: 'bg-warning/10',
  error: 'bg-error/10',
  critical: 'bg-error/20',
};

// Static map, not a templated string: Tailwind's JIT compiler only keeps
// classes it can find as literal, statically-analyzable strings. The
// previous `border-${...}` template built these class names dynamically
// at runtime, and none of "border-text-muted"/"border-warning"/
// "border-error" appeared anywhere else in the codebase as literal
// strings — so the JIT scanner never generated the CSS for them, and this
// border color silently never applied in the production build.
const levelBorderColors = {
  debug: 'border-text-muted',
  info: 'border-neon-cyan',
  warning: 'border-warning',
  error: 'border-error',
  critical: 'border-error',
};

export function LogViewer({
  logs,
  autoScroll = true,
  maxHeight = 400,
  className,
}: LogViewerProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [filter, setFilter] = useState<string>('all');

  useEffect(() => {
    if (autoScroll && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight;
    }
  }, [logs, autoScroll]);

  const filteredLogs =
    filter === 'all'
      ? logs
      : logs.filter((log) => log.level === filter);

  return (
    <div className={cn('space-y-2', className)}>
      {/* Filter */}
      <div className="flex items-center gap-2">
        <span className="text-sm text-text-secondary">Filter:</span>
        {(['all', 'debug', 'info', 'warning', 'error', 'critical'] as const).map((level) => (
          <button
            key={level}
            onClick={() => setFilter(level)}
            className={cn(
              'px-3 py-1 rounded-lg text-xs transition-colors capitalize',
              filter === level
                ? 'bg-neon-cyan/20 text-neon-cyan border border-neon-cyan/50'
                : 'bg-veil/5 text-text-secondary hover:bg-veil/10'
            )}
          >
            {level}
          </button>
        ))}
      </div>

      {/* Logs */}
      <div
        ref={containerRef}
        className="font-code text-sm space-y-1 overflow-y-auto scrollbar-custom"
        style={{ maxHeight }}
      >
        {filteredLogs.length === 0 ? (
          <div className="text-center py-8 text-text-secondary">No logs</div>
        ) : (
          filteredLogs.map((log, index) => (
            <div
              key={index}
              className={cn(
                'p-2 rounded-lg border-l-2',
                levelBgColors[log.level],
                levelBorderColors[log.level]
              )}
            >
              <div className="flex items-start gap-2">
                <span className={cn('text-xs flex-shrink-0 w-20', levelColors[log.level])}>
                  {log.timestamp}
                </span>
                <span
                  className={cn(
                    'text-xs uppercase flex-shrink-0 w-16',
                    levelColors[log.level]
                  )}
                >
                  {log.level}
                </span>
                {log.source && (
                  <span className="text-xs text-text-secondary flex-shrink-0">{renderText(log.source)}</span>
                )}
                <span className="text-text-primary flex-1">{renderText(log.message)}</span>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

