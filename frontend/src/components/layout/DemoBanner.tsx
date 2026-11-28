import React, { useState } from 'react';
import { Lock, X } from 'lucide-react';
import { DEMO_MODE } from '../../demoMode';

export const DemoBanner: React.FC = () => {
  const [visible, setVisible] = useState(true);

  if (!visible) return null;

  return (
    <div className="border-b border-slate-800 bg-sentinel-card px-4 py-2 text-xs text-slate-300">
      <div className="flex items-center justify-between max-w-7xl mx-auto">
        <div className="flex items-center gap-2">
          <div className="flex h-5 w-5 items-center justify-center rounded-full bg-blue-500/20 text-blue-400">
            <Lock className="h-3 w-3" />
          </div>
          <span className="font-semibold text-blue-300">{DEMO_MODE && 'DEMO MODE · '}AUTHORIZED ASSESSMENT ONLY:</span>
          <span className="hidden md:inline text-slate-300">
            Demo scans use simulated fixtures only and make no network requests. Live scans require recorded permission.
          </span>
          <span className="md:hidden text-slate-300">Demo scans are simulated; live scans require permission.</span>
        </div>
        <button
          onClick={() => setVisible(false)}
          className="text-slate-400 hover:text-white transition-colors ml-2"
          type="button"
          aria-label="Dismiss banner"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
};
