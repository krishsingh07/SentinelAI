import React from 'react';
import { Severity, VulnerabilityStatus, ReproducibilityStatus, ValidationStatus, AuthorizationStatus } from '../../types';

interface SeverityBadgeProps {
  severity: Severity;
  className?: string;
  size?: 'sm' | 'md' | 'lg';
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity, className = '', size = 'md' }) => {
  const styles: Record<Severity, { bg: string; text: string; border: string; dot: string }> = {
    critical: {
      bg: 'bg-red-500/10',
      text: 'text-red-400',
      border: 'border-red-500/30',
      dot: 'bg-red-500'
    },
    high: {
      bg: 'bg-orange-500/10',
      text: 'text-orange-400',
      border: 'border-orange-500/30',
      dot: 'bg-orange-500'
    },
    medium: {
      bg: 'bg-amber-500/10',
      text: 'text-amber-400',
      border: 'border-amber-500/30',
      dot: 'bg-amber-500'
    },
    low: {
      bg: 'bg-blue-500/10',
      text: 'text-blue-400',
      border: 'border-blue-500/30',
      dot: 'bg-blue-500'
    },
    informational: {
      bg: 'bg-cyan-500/10',
      text: 'text-cyan-400',
      border: 'border-cyan-500/30',
      dot: 'bg-cyan-500'
    }
  };

  const style = styles[severity] || styles.informational;

  const sizeClasses = {
    sm: 'px-2 py-0.5 text-xs',
    md: 'px-2.5 py-1 text-xs font-medium',
    lg: 'px-3 py-1.5 text-sm font-semibold'
  }[size];

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border ${style.bg} ${style.text} ${style.border} ${sizeClasses} ${className}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />
      <span className="capitalize">{severity}</span>
    </span>
  );
};

interface StatusBadgeProps {
  status: VulnerabilityStatus | ReproducibilityStatus | ValidationStatus | AuthorizationStatus;
  type?: 'status' | 'reproducibility' | 'validation' | 'authorization';
  size?: 'sm' | 'md';
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status, type = 'status', size = 'md' }) => {
  let label = status.replace('_', ' ');
  let colorClasses = 'bg-slate-800 text-slate-300 border-slate-700';

  if (status === 'open') {
    colorClasses = 'bg-rose-500/10 text-rose-400 border-rose-500/20';
  } else if (status === 'in_review') {
    colorClasses = 'bg-amber-500/10 text-amber-400 border-amber-500/20';
  } else if (status === 'confirmed') {
    colorClasses = 'bg-purple-500/10 text-purple-400 border-purple-500/20';
  } else if (status === 'resolved') {
    colorClasses = 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20';
  } else if (status === 'false_positive') {
    colorClasses = 'bg-slate-700/50 text-slate-400 border-slate-600/30';
  } else if (status === 'reproducible') {
    colorClasses = 'bg-indigo-500/10 text-indigo-400 border-indigo-500/20';
  } else if (status === 'not_reproducible') {
    colorClasses = 'bg-slate-800 text-slate-400 border-slate-700';
  } else if (status === 'needs_retest') {
    colorClasses = 'bg-amber-500/10 text-amber-300 border-amber-500/20';
  } else if (status === 'validated') {
    colorClasses = 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20';
  } else if (status === 'pending_validation') {
    colorClasses = 'bg-blue-500/10 text-blue-300 border-blue-500/20';
  } else if (status === 'rejected') {
    colorClasses = 'bg-rose-500/10 text-rose-400 border-rose-500/20';
  } else if (status === 'authorized') {
    colorClasses = 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30';
  } else if (status === 'pending') {
    colorClasses = 'bg-amber-500/10 text-amber-300 border-amber-500/30';
  } else if (status === 'unauthorized') {
    colorClasses = 'bg-rose-500/10 text-rose-400 border-rose-500/30';
  }

  const sizeClasses = size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-2.5 py-1 text-xs font-medium';

  return (
    <span className={`inline-flex items-center rounded-md border capitalize ${sizeClasses} ${colorClasses}`}>
      {label}
    </span>
  );
};
