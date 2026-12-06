'use client';

import { useState, useEffect, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Terminal, AlertCircle, CheckCircle2, Info, RefreshCw } from 'lucide-react';
import { GlassCard } from '@/components/ui/GlassCard';
import { activityApi, Activity } from '@/lib/api/activity';

interface Event {
  id: string;
  timestamp: string;
  type: 'info' | 'success' | 'warning' | 'error';
  message: string;
  moduleName?: string;
}

export function LiveEventFeed() {
  const [events, setEvents] = useState<Event[]>([]);
  const [isConnected, setIsConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const feedRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;

    const classifyActivity = (activity: Activity): Event['type'] => {
      const combined = `${activity.type} ${activity.action}`.toLowerCase();
      if (combined.includes('fail') || combined.includes('error') || combined.includes('delete')) return 'error';
      if (combined.includes('warn') || combined.includes('pause')) return 'warning';
      if (combined.includes('complete') || combined.includes('success') || combined.includes('create')) return 'success';
      return 'info';
    };

    const toEvent = (activity: Activity): Event => ({
      id: activity.activity_id,
      timestamp: new Date(activity.created_at * 1000).toLocaleTimeString(),
      type: classifyActivity(activity),
      message: activity.action || activity.type,
      moduleName: activity.entity_type || activity.username || 'System',
    });

    const loadEvents = async () => {
      try {
        const data = await activityApi.list({ limit: 50 });
        if (cancelled) return;
        setEvents(data.map(toEvent));
        setIsConnected(true);
        setError(null);
      } catch (err) {
        if (cancelled) return;
        setIsConnected(false);
        setError(err instanceof Error ? err.message : 'Unable to load activity feed');
      }
    };

    loadEvents();
    const interval = window.setInterval(loadEvents, 10000);

    return () => {
      cancelled = true;
      clearInterval(interval);
      setIsConnected(false);
    };
  }, []);

  // Auto-scroll to bottom
  useEffect(() => {
    if (feedRef.current) {
      feedRef.current.scrollTop = feedRef.current.scrollHeight;
    }
  }, [events]);

  const getEventStyle = (type: Event['type']) => {
    switch (type) {
      case 'success':
        return {
          icon: <CheckCircle2 className="w-4 h-4 text-green-400" />,
          bgColor: 'bg-green-500/10',
          borderColor: 'border-green-500/20',
          textColor: 'text-green-400'
        };
      case 'warning':
        return {
          icon: <AlertCircle className="w-4 h-4 text-yellow-500" />,
          bgColor: 'bg-yellow-500/10',
          borderColor: 'border-yellow-500/20',
          textColor: 'text-yellow-400'
        };
      case 'error':
        return {
          icon: <AlertCircle className="w-4 h-4 text-red-500" />,
          bgColor: 'bg-red-500/10',
          borderColor: 'border-red-500/20',
          textColor: 'text-red-400'
        };
      default:
        return {
          icon: <Info className="w-4 h-4 text-blue-400" />,
          bgColor: 'bg-blue-500/10',
          borderColor: 'border-blue-500/20',
          textColor: 'text-blue-400'
        };
    }
  };

  return (
    <GlassCard className="p-4 flex flex-col h-[400px]">
      <div className="flex items-center justify-between mb-4 border-b border-veil/10 pb-2">
        <div className="flex items-center gap-2">
          <Terminal className="w-5 h-5 text-primary" />
          <h3 className="text-lg font-semibold text-text-primary">Live System Events</h3>
        </div>
        <div className="flex items-center gap-2">
          <motion.div 
            animate={{ rotate: isConnected ? 360 : 0 }}
            transition={{ repeat: Infinity, duration: 2, ease: "linear" }}
          >
            <RefreshCw className={`w-4 h-4 ${isConnected ? 'text-primary' : 'text-text-secondary'}`} />
          </motion.div>
          <span className="text-xs text-text-secondary">
            {isConnected ? 'Streaming' : 'Disconnected'}
          </span>
        </div>
      </div>

      <div 
        ref={feedRef} 
        className="flex-1 overflow-y-auto space-y-2 pr-2 custom-scrollbar flex flex-col-reverse"
      >
        {events.length === 0 && (
          <div className="flex h-full items-center justify-center rounded-lg border border-veil/10 bg-veil/[0.03] px-4 text-center text-sm text-text-secondary">
            {error || 'No live activity recorded yet.'}
          </div>
        )}
        <AnimatePresence>
          {[...events].reverse().map((event) => {
            const style = getEventStyle(event.type);
            return (
              <motion.div
                key={event.id}
                initial={{ opacity: 0, x: -20, height: 0 }}
                animate={{ opacity: 1, x: 0, height: 'auto' }}
                exit={{ opacity: 0, x: 20 }}
                transition={{ duration: 0.2, type: "spring", stiffness: 100 }}
                className={`flex items-start gap-3 p-2 rounded-lg border ${style.borderColor} ${style.bgColor} backdrop-blur-sm`}
              >
                <div className="mt-0.5">{style.icon}</div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-xs font-mono text-text-secondary">{event.timestamp}</span>
                    {event.moduleName && (
                      <span className="text-xs font-semibold px-1.5 py-0.5 rounded bg-veil/5 border border-veil/10 text-text-primary">
                        {event.moduleName}
                      </span>
                    )}
                  </div>
                  <p className={`text-sm mt-0.5 ${style.textColor} break-words font-medium`}>
                    {event.message}
                  </p>
                </div>
              </motion.div>
            );
          })}
        </AnimatePresence>
      </div>
    </GlassCard>
  );
}
