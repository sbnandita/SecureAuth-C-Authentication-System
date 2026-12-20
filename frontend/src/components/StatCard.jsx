import React from 'react';

export default function StatCard({ title, value, subtitle, icon: Icon, accent = 'blue' }) {
  const accentStyles = {
    blue: 'from-cyber-blue/20 to-cyber-cyan/10 text-cyber-electric border-cyber-blue/30',
    purple: 'from-cyber-purple/20 to-fuchsia-500/10 text-purple-300 border-cyber-purple/30',
    emerald: 'from-emerald-500/20 to-teal-500/10 text-emerald-300 border-emerald-500/30',
    amber: 'from-amber-500/20 to-orange-500/10 text-amber-300 border-amber-500/30',
    rose: 'from-rose-500/20 to-pink-500/10 text-rose-300 border-rose-500/30',
  };

  return (
    <div className="glass-card-hover p-5">
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-1">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="text-2xl font-bold tracking-tight text-white">{value}</p>
          {subtitle && <p className="text-xs text-slate-400">{subtitle}</p>}
        </div>
        {Icon && (
          <div
            className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border bg-gradient-to-br ${accentStyles[accent]}`}
          >
            <Icon size={20} />
          </div>
        )}
      </div>
    </div>
  );
}
