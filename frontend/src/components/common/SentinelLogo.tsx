import React from 'react';

interface SentinelLogoProps {
  compact?: boolean;
  className?: string;
}

export const SentinelLogo: React.FC<SentinelLogoProps> = ({ compact = false, className = '' }) => {
  const wordmark = compact ? null : (
    <div className="leading-none tracking-[-0.08em]">
      <div
        className="bg-gradient-to-r from-[#7fe9ff] via-[#3bbdf8] to-[#1e8ae8] bg-clip-text text-[clamp(2.15rem,4vw,5.2rem)] font-black text-transparent"
        style={{ letterSpacing: '-0.08em' }}
      >
        SEN AI
      </div>
      <div className="mt-1 text-[clamp(1rem,1.8vw,2.25rem)] font-semibold uppercase tracking-[0.08em] text-slate-400/90">
        <span className="text-[#75d9ff]">SENTINEL</span>
        <span className="ml-3 text-[#e2ebf6]">AI</span>
      </div>
    </div>
  );

  return (
    <div className={`flex items-center gap-4 ${className}`}>
      <svg
        viewBox="0 0 200 200"
        className={compact ? 'h-10 w-10 shrink-0' : 'h-[clamp(4rem,8vw,10.5rem)] w-[clamp(4rem,8vw,10.5rem)] shrink-0'}
        aria-label="SentinelAI logo"
        role="img"
      >
        <defs>
          <linearGradient id="shieldGrad" x1="0%" x2="100%" y1="0%" y2="100%">
            <stop offset="0%" stopColor="#8FF4FF" />
            <stop offset="35%" stopColor="#59D8FF" />
            <stop offset="70%" stopColor="#1DA8F8" />
            <stop offset="100%" stopColor="#0A5AE0" />
          </linearGradient>
          <linearGradient id="coreGrad" x1="50%" x2="50%" y1="0%" y2="100%">
            <stop offset="0%" stopColor="#B6F3FF" />
            <stop offset="100%" stopColor="#67D7FF" />
          </linearGradient>
        </defs>

        <path
          d="M100 18C76 18 58 24 46 35C33 46 24 62 22 82C19 108 25 138 44 162C59 181 79 192 100 192C121 192 141 181 156 162C175 138 181 108 178 82C176 62 167 46 154 35C142 24 124 18 100 18Z"
          fill="none"
          stroke="url(#shieldGrad)"
          strokeWidth="7"
          strokeLinecap="round"
          strokeLinejoin="round"
          opacity="0.98"
        />

        <path
          d="M73 78C80 67 89 60 100 60C112 60 120 67 128 78C134 87 136 95 136 104C136 117 128 128 116 136C109 141 106 144 100 150C94 144 91 141 84 136C72 128 64 117 64 104C64 95 66 87 73 78Z"
          fill="none"
          stroke="url(#shieldGrad)"
          strokeWidth="5.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />

        <circle cx="100" cy="104" r="18" fill="none" stroke="url(#coreGrad)" strokeWidth="5.5" />
        <circle cx="100" cy="104" r="8" fill="url(#coreGrad)" opacity="0.9" />
      </svg>

      {wordmark}
    </div>
  );
};

export default SentinelLogo;
