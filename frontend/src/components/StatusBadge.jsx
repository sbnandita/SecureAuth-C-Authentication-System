import React from 'react';
import { CheckCircle2, KeyRound, Lock, LogOut, XCircle } from 'lucide-react';

const STATUS_MAP = {
  Successful: {
    className: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    icon: CheckCircle2,
  },
  Active: {
    className: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    icon: CheckCircle2,
  },
  Failed: {
    className: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    icon: XCircle,
  },
  'Account Locked': {
    className: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    icon: Lock,
  },
  Locked: {
    className: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    icon: Lock,
  },
  'Password Changed': {
    className: 'bg-cyber-blue/15 text-cyber-electric border-cyber-blue/30',
    icon: KeyRound,
  },
  Logout: {
    className: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    icon: LogOut,
  },
};

export default function StatusBadge({ status }) {
  const cfg = STATUS_MAP[status] || {
    className: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    icon: CheckCircle2,
  };
  const Icon = cfg.icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap ${cfg.className}`}
    >
      <Icon size={12} />
      {status}
    </span>
  );
}
