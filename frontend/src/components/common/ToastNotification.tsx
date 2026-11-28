import React from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { CheckCircle2, AlertCircle, AlertTriangle, Info, X } from 'lucide-react';
import { useApp } from '../../context/AppContext';

export const ToastNotificationContainer: React.FC = () => {
  const { toasts, removeToast } = useApp();

  return (
    <div className="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 max-w-sm w-full pointer-events-none">
      <AnimatePresence>
        {toasts.map((toast) => {
          const config = {
            success: {
              icon: CheckCircle2,
              bg: 'bg-slate-900 border-emerald-500/40 text-emerald-400',
              iconColor: 'text-emerald-400',
              glow: 'shadow-[0_0_15px_-3px_rgba(16,185,129,0.2)]'
            },
            error: {
              icon: AlertCircle,
              bg: 'bg-slate-900 border-rose-500/40 text-rose-400',
              iconColor: 'text-rose-400',
              glow: 'shadow-[0_0_15px_-3px_rgba(239,68,68,0.2)]'
            },
            warning: {
              icon: AlertTriangle,
              bg: 'bg-slate-900 border-amber-500/40 text-amber-400',
              iconColor: 'text-amber-400',
              glow: 'shadow-[0_0_15px_-3px_rgba(245,158,11,0.2)]'
            },
            info: {
              icon: Info,
              bg: 'bg-slate-900 border-blue-500/40 text-blue-400',
              iconColor: 'text-blue-400',
              glow: 'shadow-[0_0_15px_-3px_rgba(59,130,246,0.2)]'
            }
          }[toast.type];

          const Icon = config.icon;

          return (
            <motion.div
              key={toast.id}
              initial={{ opacity: 0, y: 15, scale: 0.95 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, scale: 0.9, transition: { duration: 0.15 } }}
              className={`pointer-events-auto flex items-start gap-3 rounded-xl border p-4 shadow-xl ${config.bg} ${config.glow}`}
            >
              <Icon className={`h-5 w-5 shrink-0 mt-0.5 ${config.iconColor}`} />
              <div className="flex-1 min-w-0">
                <h5 className="text-xs font-semibold text-white tracking-wide">{toast.title}</h5>
                {toast.message && (
                  <p className="mt-0.5 text-xs text-slate-300 leading-snug">{toast.message}</p>
                )}
              </div>
              <button
                onClick={() => removeToast(toast.id)}
                className="shrink-0 text-slate-400 hover:text-white transition-colors"
                type="button"
                aria-label="Close notification"
              >
                <X className="h-4 w-4" />
              </button>
            </motion.div>
          );
        })}
      </AnimatePresence>
    </div>
  );
};
