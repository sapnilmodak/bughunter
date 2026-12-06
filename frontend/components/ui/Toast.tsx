'use client';

import { cn } from '@/lib/utils';
import { motion, AnimatePresence } from 'framer-motion';
import { CheckCircle2, XCircle, AlertTriangle, Info, X } from 'lucide-react';
import { ReactNode, useEffect } from 'react';

export type ToastVariant = 'success' | 'error' | 'warning' | 'info';

interface ToastProps {
  id: string;
  message: string;
  variant?: ToastVariant;
  duration?: number;
  onClose: (id: string) => void;
}

const variantStyles = {
  success: {
    bg: 'border-l-success',
    border: '',
    text: 'text-success',
    icon: CheckCircle2,
  },
  error: {
    bg: 'border-l-error',
    border: '',
    text: 'text-error',
    icon: XCircle,
  },
  warning: {
    bg: 'border-l-warning',
    border: '',
    text: 'text-warning',
    icon: AlertTriangle,
  },
  info: {
    bg: 'border-l-info',
    border: '',
    text: 'text-info',
    icon: Info,
  },
};

export function Toast({ id, message, variant = 'info', duration = 5000, onClose }: ToastProps) {
  useEffect(() => {
    if (duration > 0) {
      const timer = setTimeout(() => {
        onClose(id);
      }, duration);
      return () => clearTimeout(timer);
    }
  }, [id, duration, onClose]);

  const styles = variantStyles[variant];
  const Icon = styles.icon;

  return (
    <motion.div
      initial={{ opacity: 0, y: -20, scale: 0.95 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      exit={{ opacity: 0, scale: 0.95, transition: { duration: 0.2 } }}
      className={cn(
        'min-w-[300px] max-w-md rounded-[10px] border border-[color:var(--border-strong)] border-l-[3px] bg-[color:var(--surface-2)] px-[14px] py-3 shadow-[var(--shadow-md)]',
        styles.bg,
        styles.border
      )}
    >
      <div className="flex items-start gap-3">
        <Icon className={cn('mt-0.5 h-4 w-4 flex-shrink-0', styles.text)} />
        <p className="flex-1 text-[13px] text-text-primary">{message}</p>
        <button
          onClick={() => onClose(id)}
          className="text-text-muted transition-colors hover:text-text-primary"
          aria-label="Close"
        >
          <X className="w-4 h-4" />
        </button>
      </div>
    </motion.div>
  );
}

interface ToastContainerProps {
  toasts: Array<{ id: string; message: string; variant?: ToastVariant }>;
  onClose: (id: string) => void;
}

export function ToastContainer({ toasts, onClose }: ToastContainerProps) {
  return (
    <div className="fixed z-[80] flex flex-col gap-2 pointer-events-none top-[max(1rem,env(safe-area-inset-top,0px))] right-[max(1rem,env(safe-area-inset-right,0px))]">
      <AnimatePresence>
        {toasts.map((toast) => (
          <div key={toast.id} className="pointer-events-auto">
            <Toast {...toast} onClose={onClose} />
          </div>
        ))}
      </AnimatePresence>
    </div>
  );
}

