import React from 'react';
import { Lock, Shield } from 'lucide-react';

export default function Logo({ size = 'md', showTagline = false }) {
  const iconWrap =
    size === 'sm' ? 'h-8 w-8 rounded-lg' : size === 'lg' ? 'h-12 w-12 rounded-2xl' : 'h-10 w-10 rounded-xl';
  const shieldSize = size === 'sm' ? 18 : size === 'lg' ? 28 : 22;
  const lockSize = size === 'sm' ? 9 : size === 'lg' ? 13 : 11;
  const textSize = size === 'sm' ? 'text-lg' : size === 'lg' ? 'text-2xl' : 'text-xl';

  return (
    <div className="inline-flex items-center gap-3 select-none">
      <div
        className={`relative flex items-center justify-center ${iconWrap} bg-gradient-to-br from-cyber-blue via-cyber-electric/80 to-cyber-purple shadow-lg shadow-cyber-blue/25`}
      >
        <Shield size={shieldSize} className="text-white fill-white/15" strokeWidth={2} />
        <Lock
          size={lockSize}
          className="absolute text-white"
          style={{ marginTop: '1px' }}
          strokeWidth={2.6}
        />
      </div>
      <div className="flex flex-col leading-tight">
        <span className={`${textSize} font-extrabold tracking-tight text-white`}>
          Secure<span className="bg-gradient-to-r from-cyber-electric to-cyber-purple bg-clip-text text-transparent">Auth</span>
        </span>
        {showTagline && (
          <span className="text-[10px] font-medium uppercase tracking-widest text-slate-400">
            Identity Protection
          </span>
        )}
      </div>
    </div>
  );
}
