'use client';

import { GlassCard } from '@/components/ui/GlassCard';
import { StatusIndicator } from '@/components/ui/StatusIndicator';
import { HolographicBadge } from '@/components/ui/HolographicBadge';
import { ProgressRing } from '@/components/ui/ProgressRing';
import { formatRelativeTime } from '@/lib/utils/formatters';
import { Scan } from '@/types';
import Link from 'next/link';
import { useState } from 'react';
import { motion } from 'framer-motion';
import {
  Play,
  Pause,
  X,
  Copy,
  MoreVertical,
  ExternalLink,
  AlertTriangle,
  CheckCircle2,
  Clock,
} from 'lucide-react';
import { scansApi } from '@/lib/api/scans';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { cn } from '@/lib/utils';

interface ScanCardProps {
  scan: Scan;
  className?: string;
  selected?: boolean;
  onSelect?: () => void;
  showCheckbox?: boolean;
}

export function ScanCard({ scan, className, selected, onSelect, showCheckbox }: ScanCardProps) {
  const [showActions, setShowActions] = useState(false);
  const queryClient = useQueryClient();

  const pauseMutation = useMutation({
    mutationFn: () => scansApi.pause(scan.id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      queryClient.invalidateQueries({ queryKey: ['scan', scan.id] });
    },
  });

  const resumeMutation = useMutation({
    mutationFn: () => scansApi.resume(scan.id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      queryClient.invalidateQueries({ queryKey: ['scan', scan.id] });
    },
  });

  const cancelMutation = useMutation({
    mutationFn: () => scansApi.cancel(scan.id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  const cloneMutation = useMutation({
    mutationFn: () => scansApi.clone(scan.id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  const handleAction = (e: React.MouseEvent, action: () => void) => {
    e.preventDefault();
    e.stopPropagation();
    action();
    setShowActions(false);
  };

  const getStatusIcon = () => {
    switch (scan.status) {
      case 'running':
        return <Play className="w-4 h-4" />;
      case 'completed':
        return <CheckCircle2 className="w-4 h-4" />;
      case 'failed':
        return <AlertTriangle className="w-4 h-4" />;
      case 'paused':
        return <Pause className="w-4 h-4" />;
      default:
        return <Clock className="w-4 h-4" />;
    }
  };

  const getStatusColor = () => {
    switch (scan.status) {
      case 'running':
        return '#2dd4bf';
      case 'completed':
        return '#34d399';
      case 'failed':
        return '#f65466';
      case 'paused':
        return '#f7b540';
      default:
        return '#888';
    }
  };

  return (
    <motion.div
      className={cn('relative', className)}
      whileHover={{ scale: 1.02 }}
      transition={{ duration: 0.2 }}
    >
      <Link href={`/scans/${scan.id}`}>
        <GlassCard
          hover
          glow={scan.status === 'running'}
          className={cn(
            'h-full relative overflow-hidden transition-all',
            selected && 'ring-2 ring-accent border-accent/50',
            scan.status === 'running' && 'border-accent/30'
          )}
        >
          {/* Selection Checkbox */}
          {showCheckbox && (
            <div
              className="absolute top-4 right-4 z-10"
              onClick={(e) => {
                e.preventDefault();
                e.stopPropagation();
                onSelect?.();
              }}
            >
              <input
                type="checkbox"
                checked={selected}
                onChange={() => {}}
                className="w-5 h-5 rounded border-veil/20 bg-veil/5 text-accent focus:ring-accent focus:ring-offset-0 cursor-pointer"
                onClick={(e) => {
                  e.stopPropagation();
                  onSelect?.();
                }}
              />
            </div>
          )}

          {/* Actions Menu */}
          <div className="absolute top-4 right-4 z-10">
            <div className="relative">
              <button
                onClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  setShowActions(!showActions);
                }}
                className="p-2 rounded-lg hover:bg-veil/10 transition-colors"
              >
                <MoreVertical className="w-4 h-4 text-text-secondary" />
              </button>

              {showActions && (
                <div className="absolute right-0 top-full mt-2 w-48 glass border border-veil/10 rounded-lg shadow-xl z-20">
                  <div className="p-2 space-y-1">
                    {scan.status === 'running' && (
                      <button
                        onClick={(e) => handleAction(e, () => pauseMutation.mutate())}
                        className="w-full text-left px-3 py-2 rounded-lg hover:bg-veil/10 text-text-primary flex items-center gap-2 text-sm"
                      >
                        <Pause className="w-4 h-4" />
                        Pause
                      </button>
                    )}
                    {scan.status === 'paused' && (
                      <button
                        onClick={(e) => handleAction(e, () => resumeMutation.mutate())}
                        className="w-full text-left px-3 py-2 rounded-lg hover:bg-veil/10 text-text-primary flex items-center gap-2 text-sm"
                      >
                        <Play className="w-4 h-4" />
                        Resume
                      </button>
                    )}
                    {(scan.status === 'running' || scan.status === 'paused') && (
                      <button
                        onClick={(e) => handleAction(e, () => cancelMutation.mutate())}
                        className="w-full text-left px-3 py-2 rounded-lg hover:bg-red-500/10 text-red-400 flex items-center gap-2 text-sm"
                      >
                        <X className="w-4 h-4" />
                        Cancel
                      </button>
                    )}
                    <button
                      onClick={(e) => handleAction(e, () => cloneMutation.mutate())}
                      className="w-full text-left px-3 py-2 rounded-lg hover:bg-veil/10 text-text-primary flex items-center gap-2 text-sm"
                    >
                      <Copy className="w-4 h-4" />
                      Clone
                    </button>
                    <a
                      href={scan.target}
                      target="_blank"
                      rel="noopener noreferrer"
                      onClick={(e) => e.stopPropagation()}
                      className="block w-full text-left px-3 py-2 rounded-lg hover:bg-veil/10 text-text-primary flex items-center gap-2 text-sm"
                    >
                      <ExternalLink className="w-4 h-4" />
                      Open Target
                    </a>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="space-y-4 p-6">
            {/* Header */}
            <div className="flex items-start justify-between gap-4">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-2">
                  {getStatusIcon()}
                  <h3 className="text-lg font-medium text-text-primary truncate">
                    {scan.target}
                  </h3>
                </div>
                <p className="text-xs text-text-secondary">
                  {formatRelativeTime(scan.created_at)}
                </p>
              </div>
              <StatusIndicator
                status={scan.status as any}
                pulse={scan.status === 'running'}
              />
            </div>

            {/* Status Badge */}
            <div className="flex items-center gap-2 flex-wrap">
              <HolographicBadge
                label={scan.status}
                variant="status"
                color={getStatusColor()}
              />
              {scan.findings_count !== undefined && scan.findings_count > 0 && (
                <span className="text-xs px-2 py-1 rounded-lg bg-red-500/20 text-red-400 border border-red-500/30">
                  {scan.findings_count} finding{scan.findings_count !== 1 ? 's' : ''}
                </span>
              )}
            </div>

            {/* Progress */}
            {scan.status === 'running' && (
              <div className="space-y-2">
                <div className="flex items-center justify-between text-sm">
                  <span className="text-text-secondary">Progress</span>
                  <span className="text-accent font-medium">{Math.round(scan.progress)}%</span>
                </div>
                <div className="flex items-center gap-4">
                  <ProgressRing
                    progress={scan.progress}
                    size={60}
                    showLabel={false}
                    color={getStatusColor()}
                  />
                  <div className="flex-1 h-2 bg-veil/10 rounded-full overflow-hidden">
                    <motion.div
                      className="h-full bg-accent transition-all"
                      style={{ width: `${scan.progress}%` }}
                      initial={{ width: 0 }}
                      animate={{ width: `${scan.progress}%` }}
                      transition={{ duration: 0.5 }}
                    />
                  </div>
                </div>
              </div>
            )}

            {/* Stats */}
            {scan.stats && (
              <div className="grid grid-cols-4 gap-2 pt-2 border-t border-veil/10">
                <div className="text-center">
                  <p className="text-xs text-text-secondary">Tests</p>
                  <p className="text-sm font-medium text-text-primary">
                    {scan.stats.completed_tests || 0}/{scan.stats.total_tests || 0}
                  </p>
                </div>
                <div className="text-center">
                  <p className="text-xs text-text-secondary">Findings</p>
                  <p className="text-sm font-medium text-accent">
                    {scan.findings_count || 0}
                  </p>
                </div>
                <div className="text-center">
                  <p className="text-xs text-text-secondary">PoCs</p>
                  <p className="text-sm font-medium text-purple-400">
                    {scan.stats.pocs_generated || 0}
                  </p>
                </div>
                <div className="text-center">
                  <p className="text-xs text-text-secondary">Failed</p>
                  <p className="text-sm font-medium text-red-400">
                    {scan.stats.failed_tests || 0}
                  </p>
                </div>
              </div>
            )}

            {/* Glow effect for running scans */}
            {scan.status === 'running' && (
              <div className="absolute inset-0 pointer-events-none">
                <div className="absolute inset-0 bg-accent/5 animate-pulse" />
              </div>
            )}
          </div>
        </GlassCard>
      </Link>

      {/* Click outside to close actions */}
      {showActions && (
        <div
          className="fixed inset-0 z-10"
          onClick={(e) => {
            e.preventDefault();
            setShowActions(false);
          }}
        />
      )}
    </motion.div>
  );
}
