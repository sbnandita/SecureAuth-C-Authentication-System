import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  KeyRound,
  Loader2,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import DashboardLayout from '../layouts/DashboardLayout';
import StatCard from '../components/StatCard';
import StatusBadge from '../components/StatusBadge';
import { useAuth } from '../context/AuthContext';
import { extractErrorMessage, userApi } from '../services/api';

export default function DashboardPage() {
  const { user } = useAuth();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    userApi
      .securityStatus()
      .then((res) => setData(res.data))
      .catch((err) => setError(extractErrorMessage(err, 'Failed to load dashboard data.')))
      .finally(() => setLoading(false));
  }, []);

  const status = data?.status;
  const recentActivity = data?.recentActivity || [];
  const trend = data?.activityTrend || [];

  return (
    <DashboardLayout>
      <div className="mx-auto max-w-7xl space-y-6">
        {/* Header */}
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <h1 className="text-2xl font-bold text-white sm:text-3xl">
              Welcome back, {user?.fullName?.split(' ')[0] || user?.username}
            </h1>
            <p className="mt-1 text-sm text-slate-400">
              Your real-time authentication health and account protection overview.
            </p>
          </div>
          <div className="flex gap-2.5">
            <Link to="/password-analyzer" className="btn-secondary">
              <ShieldCheck size={16} />
              Analyze Password
            </Link>
            <Link to="/change-password" className="btn-primary">
              <KeyRound size={16} />
              Change Password
            </Link>
          </div>
        </div>

        {loading ? (
          <div className="glass-card flex items-center justify-center gap-3 p-12 text-slate-400">
            <Loader2 className="h-6 w-6 animate-spin text-cyber-electric" />
            Loading live security metrics from C backend...
          </div>
        ) : error ? (
          <div className="glass-card border-rose-500/40 bg-rose-500/10 p-5 text-sm text-rose-200">
            {error}
          </div>
        ) : (
          <>
            {/* 6 Statistics Cards */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-3">
              <StatCard
                title="Account Status"
                value={status?.isLocked ? 'Locked' : 'Active'}
                subtitle={`Role: ${user?.role || 'user'}`}
                icon={CheckCircle2}
                accent={status?.isLocked ? 'rose' : 'emerald'}
              />
              <StatCard
                title="Password Protection"
                value={status?.hashAlgorithm || 'Argon2id'}
                subtitle={`Policy: ${status?.passwordPolicyStatus || 'Compliant'}`}
                icon={KeyRound}
                accent="purple"
              />
              <StatCard
                title="Successful Logins"
                value={status?.successfulLogins ?? 0}
                subtitle="Recorded in SQLite"
                icon={Activity}
                accent="blue"
              />
              <StatCard
                title="Failed Login Attempts"
                value={status?.failedLogins ?? 0}
                subtitle={`${status?.failedAttempts ?? 0} / ${status?.maxAttempts ?? 3} consecutive active`}
                icon={XCircle}
                accent={status?.failedAttempts > 0 ? 'amber' : 'blue'}
              />
              <StatCard
                title="Last Login (UTC)"
                value={status?.lastLogin ? status.lastLogin.split(' ')[1] : 'First Visit'}
                subtitle={status?.lastLogin ? status.lastLogin.split(' ')[0] : 'Session active'}
                icon={Clock}
                accent="blue"
              />
              <StatCard
                title="Security Score"
                value={`${status?.securityScore ?? 0} / 100`}
                subtitle={`${status?.activeSessions ?? 1} active session(s)`}
                icon={ShieldCheck}
                accent={(status?.securityScore ?? 0) >= 80 ? 'emerald' : 'amber'}
              />
            </div>

            {/* Chart + Password Status */}
            <div className="grid gap-6 lg:grid-cols-12">
              <div className="glass-card p-6 lg:col-span-8">
                <div className="mb-5 flex items-center justify-between">
                  <div>
                    <h2 className="text-lg font-semibold text-white">Login Activity Trend</h2>
                    <p className="text-xs text-slate-400">
                      Successful vs. failed login attempts recorded by date (UTC)
                    </p>
                  </div>
                </div>
                {trend.length === 0 ? (
                  <div className="flex h-60 items-center justify-center text-sm text-slate-400">
                    No activity recorded yet.
                  </div>
                ) : (
                  <div className="h-64 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={trend}>
                        <defs>
                          <linearGradient id="succGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.35} />
                            <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                          </linearGradient>
                          <linearGradient id="failGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.35} />
                            <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e294d" />
                        <XAxis dataKey="day" stroke="#94a3b8" fontSize={12} />
                        <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#0f162c',
                            border: '1px solid #2b3a67',
                            borderRadius: '12px',
                            color: '#f1f5f9',
                          }}
                        />
                        <Area
                          type="monotone"
                          dataKey="successful"
                          name="Successful"
                          stroke="#38bdf8"
                          strokeWidth={2}
                          fill="url(#succGrad)"
                        />
                        <Area
                          type="monotone"
                          dataKey="failed"
                          name="Failed"
                          stroke="#f43f5e"
                          strokeWidth={2}
                          fill="url(#failGrad)"
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </div>

              <div className="glass-card p-6 lg:col-span-4 space-y-5">
                <h2 className="text-lg font-semibold text-white">Security Recommendations</h2>
                <div className="space-y-3 text-sm">
                  <div className="flex items-start gap-3 rounded-xl border border-emerald-500/25 bg-emerald-500/10 p-3.5">
                    <CheckCircle2 size={18} className="mt-0.5 shrink-0 text-emerald-400" />
                    <div>
                      <p className="font-semibold text-emerald-200">Argon2id Protection Active</p>
                      <p className="mt-0.5 text-xs text-slate-300">
                        Your credentials are hashed with salted Argon2id in libsodium.
                      </p>
                    </div>
                  </div>
                  <div className="flex items-start gap-3 rounded-xl border border-cyber-blue/25 bg-cyber-blue/10 p-3.5">
                    <ShieldCheck size={18} className="mt-0.5 shrink-0 text-cyber-electric" />
                    <div>
                      <p className="font-semibold text-blue-200">Password Reuse Blocked</p>
                      <p className="mt-0.5 text-xs text-slate-300">
                        Last {status?.passwordHistoryDepth ?? 5} password hashes are enforced on
                        every password change.
                      </p>
                    </div>
                  </div>
                  {(status?.activeSessions ?? 0) > 1 && (
                    <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5">
                      <AlertTriangle size={18} className="mt-0.5 shrink-0 text-amber-400" />
                      <div>
                        <p className="font-semibold text-amber-200">
                          {status.activeSessions} Active Sessions
                        </p>
                        <p className="mt-0.5 text-xs text-slate-300">
                          Review open sessions under{' '}
                          <Link to="/settings" className="underline text-amber-200">
                            Security Settings
                          </Link>
                          .
                        </p>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Recent Login History */}
            <div className="glass-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-navy-700/70 px-6 py-4">
                <h2 className="text-lg font-semibold text-white">Recent Account Activity</h2>
                <Link to="/login-history" className="text-xs font-semibold text-cyber-electric hover:underline">
                  View full history →
                </Link>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="bg-navy-900/70 text-xs uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-6 py-3">Date (UTC)</th>
                      <th className="px-6 py-3">Time</th>
                      <th className="px-6 py-3">Event Type</th>
                      <th className="px-6 py-3">Status</th>
                      <th className="px-6 py-3">IP Address</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800/80">
                    {recentActivity.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-6 py-8 text-center text-slate-400">
                          No login events recorded yet.
                        </td>
                      </tr>
                    ) : (
                      recentActivity.map((item) => (
                        <tr key={item.id} className="transition hover:bg-navy-800/40">
                          <td className="px-6 py-3 font-mono text-xs text-slate-300">{item.date}</td>
                          <td className="px-6 py-3 font-mono text-xs text-slate-400">{item.time}</td>
                          <td className="px-6 py-3 font-mono text-xs text-slate-200">{item.eventType}</td>
                          <td className="px-6 py-3">
                            <StatusBadge status={item.status} />
                          </td>
                          <td className="px-6 py-3 font-mono text-xs text-slate-400">
                            {item.ipAddress || 'Unavailable'}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </div>
    </DashboardLayout>
  );
}
