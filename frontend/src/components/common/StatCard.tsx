import React, { ReactNode } from 'react';
import { LucideIcon } from 'lucide-react';

interface StatCardProps {
  title: string;
  value: string | number;
  subValue?: string;
  trend?: 'up' | 'down' | 'neutral';
  trendValue?: string;
  icon: LucideIcon;
  color?: 'blue' | 'purple' | 'emerald' | 'amber' | 'rose' | 'cyan';
  badge?: string;
  onClick?: () => void;
}

export const StatCard: React.FC<StatCardProps> = ({
  title,
  value,
  subValue,
  trend,
  trendValue,
  icon: Icon,
  color = 'blue',
  badge,
  onClick
}) => {
  const colorStyles = {
    blue: {
      iconBg: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
      glow: 'hover:border-blue-500/30 hover:shadow-glow-sm',
      accent: 'text-blue-400'
    },
    purple: {
      iconBg: 'bg-purple-500/10 text-purple-400 border-purple-500/20',
      glow: 'hover:border-purple-500/30 hover:shadow-glow-purple',
      accent: 'text-purple-400'
    },
    emerald: {
      iconBg: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
      glow: 'hover:border-emerald-500/30 hover:shadow-glow-emerald',
      accent: 'text-emerald-400'
    },
    amber: {
      iconBg: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
      glow: 'hover:border-amber-500/30',
      accent: 'text-amber-400'
    },
    rose: {
      iconBg: 'bg-rose-500/10 text-rose-400 border-rose-500/20',
      glow: 'hover:border-rose-500/30 hover:shadow-glow-rose',
      accent: 'text-rose-400'
    },
    cyan: {
      iconBg: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
      glow: 'hover:border-cyan-500/30',
      accent: 'text-cyan-400'
    }
  }[color];

  return (
    <div
      onClick={onClick}
      className={`glass-card rounded-xl p-5 border border-slate-800 transition-all duration-200 ${
        colorStyles.glow
      } ${onClick ? 'cursor-pointer hover:-translate-y-0.5' : ''}`}
    >
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">{title}</span>
        <div className="flex items-center gap-2">
          {badge && (
            <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-300 border border-slate-700">
              {badge}
            </span>
          )}
          <div className={`flex h-10 w-10 items-center justify-center rounded-lg border ${colorStyles.iconBg}`}>
            <Icon className="h-5 w-5" />
          </div>
        </div>
      </div>

      <div className="mt-3 flex items-baseline gap-2">
        <span className="text-2xl font-bold tracking-tight text-white">{value}</span>
        {subValue && <span className="text-xs text-slate-400 font-medium">{subValue}</span>}
      </div>

      {trendValue && (
        <div className="mt-2 flex items-center gap-1.5 text-xs">
          <span
            className={`font-semibold ${
              trend === 'up' ? 'text-emerald-400' : trend === 'down' ? 'text-rose-400' : 'text-slate-400'
            }`}
          >
            {trend === 'up' ? '↑' : trend === 'down' ? '↓' : '•'} {trendValue}
          </span>
          <span className="text-slate-500 text-[11px]">vs last month</span>
        </div>
      )}
    </div>
  );
};
