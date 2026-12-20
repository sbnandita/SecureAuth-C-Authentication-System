import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Download,
  Loader2,
  Lock,
  Search,
  ShieldCheck,
  Unlock,
  Users,
  XCircle,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import DashboardLayout from '../layouts/DashboardLayout';
import StatCard from '../components/StatCard';
import StatusBadge from '../components/StatusBadge';
import { adminApi, extractErrorMessage } from '../services/api';

export default function AdminDashboardPage() {
  const [dashboard, setDashboard] = useState(null);
  const [users, setUsers] = useState([]);
  const [lockedAccounts, setLockedAccounts] = useState([]);
  const [activity, setActivity] = useState([]);
  const [search, setSearch] = useState('');
  const [tab, setTab] = useState('users');
  const [loading, setLoading] = useState(true);
  const [unlockingId, setUnlockingId] = useState(null);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const loadAll = useCallback(async () => {
    setError('');
    try {
      const [dashRes, usersRes, lockedRes, actRes] = await Promise.all([
        adminApi.dashboard(),
        adminApi.users(search),
        adminApi.lockedAccounts(),
        adminApi.loginActivity({ page: 1, limit: 25 }),
      ]);
      setDashboard(dashRes.data);
      setUsers(usersRes.data?.users || []);
      setLockedAccounts(lockedRes.data?.lockedAccounts || []);
      setActivity(actRes.data?.records || []);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load admin console.'));
    } finally {
      setLoading(false);
    }
  }, [search]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleUnlock = async (userId, username) => {
    setUnlockingId(userId);
    setNotice('');
    setError('');
    try {
      await adminApi.unlockAccount(userId);
      setNotice(`Account '${username}' has been unlocked and failed login count reset to 0.`);
      await loadAll();
    } catch (err) {
      setError(extractErrorMessage(err, 'Could not unlock account.'));
    } finally {
      setUnlockingId(null);
    }
  };

  const handleExportCsv = async () => {
    setError('');
    try {
      const res = await adminApi.exportReportCsv();
      const blob = new Blob([res.data], { type: 'text/csv;charset=utf-8;' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'secureauth-login-activity.csv';
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
      setNotice('CSV login activity report exported successfully.');
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to export CSV report.'));
    }
  };

  const stats = dashboard?.stats;
  const trend = dashboard?.activityTrend || [];

  return (
    <DashboardLayout>
      <div className="mx-auto max-w-7xl space-y-6">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <h1 className="text-2xl font-bold text-white sm:text-3xl">Administrator Console</h1>
            <p className="mt-1 text-sm text-slate-400">
              System-wide user monitoring, lockout remediation, security analytics, and CSV reports.
            </p>
          </div>
          <button type="button" onClick={handleExportCsv} className="btn-primary">
            <Download size={16} />
            Export Report (CSV)
          </button>
        </div>

        {notice && (
          <div className="glass-card flex items-center gap-2.5 border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
            <CheckCircle2 size={18} className="text-emerald-400" />
            {notice}
          </div>
        )}

        {error && (
          <div className="glass-card border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
            {error}
          </div>
        )}

        {loading ? (
          <div className="glass-card flex items-center justify-center gap-3 p-12 text-slate-400">
            <Loader2 className="h-6 w-6 animate-spin text-cyber-electric" />
            Loading administrator telemetry...
          </div>
        ) : (
          <>
            {/* Admin Stats */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
              <StatCard
                title="Total Users"
                value={stats?.totalUsers ?? 0}
                icon={Users}
                accent="blue"
              />
              <StatCard
                title="Active Accounts"
                value={stats?.activeAccounts ?? 0}
                icon={ShieldCheck}
                accent="emerald"
              />
              <StatCard
                title="Locked Accounts"
                value={stats?.lockedAccounts ?? 0}
                icon={Lock}
                accent={(stats?.lockedAccounts ?? 0) > 0 ? 'rose' : 'blue'}
              />
              <StatCard
                title="Successful Logins"
                value={stats?.totalSuccessfulLogins ?? 0}
                icon={Activity}
                accent="purple"
              />
              <StatCard
                title="Failed Logins"
                value={stats?.totalFailedLogins ?? 0}
                icon={XCircle}
                accent="amber"
              />
            </div>

            {/* Security Analytics Chart */}
            <div className="glass-card p-6">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-lg font-semibold text-white">System Login Analytics</h2>
                  <p className="text-xs text-slate-400">
                    Daily successful vs. failed authentication attempts across all accounts
                  </p>
                </div>
                <span className="text-xs font-mono text-slate-400">
                  Audit log entries (FILE *): {stats?.logFileEntries ?? 0}
                </span>
              </div>
              {trend.length === 0 ? (
                <div className="flex h-56 items-center justify-center text-sm text-slate-400">
                  No analytics data yet.
                </div>
              ) : (
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={trend}>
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
                      <Bar dataKey="successful" name="Successful" fill="#3b82f6" radius={[6, 6, 0, 0]} />
                      <Bar dataKey="failed" name="Failed" fill="#f43f5e" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            {/* Tabs */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="inline-flex rounded-xl border border-navy-700 bg-navy-900/80 p-1">
                {[
                  { id: 'users', label: `Registered Users (${users.length})` },
                  { id: 'locked', label: `Locked Accounts (${lockedAccounts.length})` },
                  { id: 'activity', label: `Login Activity (${activity.length})` },
                ].map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setTab(item.id)}
                    className={`rounded-lg px-4 py-2 text-xs font-semibold transition ${
                      tab === item.id
                        ? 'bg-cyber-blue text-white shadow'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>

              {tab === 'users' && (
                <div className="relative w-full sm:w-72">
                  <Search size={16} className="absolute left-3.5 top-3 text-slate-500" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search users by name or email..."
                    className="input-field pl-10"
                  />
                </div>
              )}
            </div>

            {/* Users Table */}
            {tab === 'users' && (
              <div className="glass-card overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="bg-navy-900/80 text-xs uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-5 py-3.5">User</th>
                      <th className="px-5 py-3.5">Email</th>
                      <th className="px-5 py-3.5">Role</th>
                      <th className="px-5 py-3.5">Failed</th>
                      <th className="px-5 py-3.5">Status</th>
                      <th className="px-5 py-3.5">Last Login</th>
                      <th className="px-5 py-3.5 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800/80">
                    {users.map((u) => (
                      <tr key={u.id} className="hover:bg-navy-800/40">
                        <td className="px-5 py-3.5">
                          <p className="font-semibold text-white">{u.fullName}</p>
                          <p className="text-xs text-slate-400">@{u.username}</p>
                        </td>
                        <td className="px-5 py-3.5 text-slate-300">{u.email}</td>
                        <td className="px-5 py-3.5 capitalize text-slate-300">{u.role}</td>
                        <td className="px-5 py-3.5 font-mono text-xs text-slate-300">
                          {u.failedAttempts} / 3
                        </td>
                        <td className="px-5 py-3.5">
                          <StatusBadge status={u.isLocked ? 'Locked' : 'Active'} />
                        </td>
                        <td className="px-5 py-3.5 font-mono text-xs text-slate-400">
                          {u.lastLogin || 'Never'}
                        </td>
                        <td className="px-5 py-3.5 text-right">
                          {u.isLocked ? (
                            <button
                              type="button"
                              disabled={unlockingId === u.id}
                              onClick={() => handleUnlock(u.id, u.username)}
                              className="btn-secondary !px-3 !py-1.5 !text-xs"
                            >
                              {unlockingId === u.id ? (
                                <Loader2 size={14} className="animate-spin" />
                              ) : (
                                <Unlock size={14} />
                              )}
                              Unlock
                            </button>
                          ) : (
                            <span className="text-xs text-slate-500">—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Locked Accounts Table */}
            {tab === 'locked' && (
              <div className="glass-card overflow-x-auto">
                {lockedAccounts.length === 0 ? (
                  <div className="p-10 text-center text-sm text-emerald-300">
                    All accounts are currently healthy — zero locked accounts.
                  </div>
                ) : (
                  <table className="w-full text-left text-sm">
                    <thead className="bg-navy-900/80 text-xs uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-5 py-3.5">User</th>
                        <th className="px-5 py-3.5">Email</th>
                        <th className="px-5 py-3.5">Failed Attempts</th>
                        <th className="px-5 py-3.5">Status</th>
                        <th className="px-5 py-3.5 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-navy-800/80">
                      {lockedAccounts.map((u) => (
                        <tr key={u.id} className="hover:bg-navy-800/40">
                          <td className="px-5 py-3.5">
                            <p className="font-semibold text-white">{u.fullName}</p>
                            <p className="text-xs text-slate-400">@{u.username}</p>
                          </td>
                          <td className="px-5 py-3.5 text-slate-300">{u.email}</td>
                          <td className="px-5 py-3.5 font-mono text-xs text-rose-300">
                            {u.failedAttempts} consecutive
                          </td>
                          <td className="px-5 py-3.5">
                            <StatusBadge status="Locked" />
                          </td>
                          <td className="px-5 py-3.5 text-right">
                            <button
                              type="button"
                              disabled={unlockingId === u.id}
                              onClick={() => handleUnlock(u.id, u.username)}
                              className="btn-primary !px-3.5 !py-1.5 !text-xs"
                            >
                              {unlockingId === u.id ? (
                                <Loader2 size={14} className="animate-spin" />
                              ) : (
                                <Unlock size={14} />
                              )}
                              Unlock Account
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {/* Activity Table */}
            {tab === 'activity' && (
              <div className="glass-card overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="bg-navy-900/80 text-xs uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-5 py-3.5">Timestamp (UTC)</th>
                      <th className="px-5 py-3.5">Username</th>
                      <th className="px-5 py-3.5">Event</th>
                      <th className="px-5 py-3.5">Status</th>
                      <th className="px-5 py-3.5">IP Address</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800/80">
                    {activity.map((a) => (
                      <tr key={a.id} className="hover:bg-navy-800/40">
                        <td className="px-5 py-3.5 font-mono text-xs text-slate-300">{a.timestamp}</td>
                        <td className="px-5 py-3.5 font-medium text-white">{a.username}</td>
                        <td className="px-5 py-3.5 font-mono text-xs text-slate-300">{a.eventType}</td>
                        <td className="px-5 py-3.5">
                          <StatusBadge status={a.status} />
                        </td>
                        <td className="px-5 py-3.5 font-mono text-xs text-slate-400">
                          {a.ipAddress || 'Unavailable'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </div>
    </DashboardLayout>
  );
}
