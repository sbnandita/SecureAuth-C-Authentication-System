import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { KeyRound, Loader2, Lock, LogOut, ShieldCheck, Smartphone } from 'lucide-react';
import DashboardLayout from '../layouts/DashboardLayout';
import StatusBadge from '../components/StatusBadge';
import { useAuth } from '../context/AuthContext';
import { extractErrorMessage, userApi } from '../services/api';

export default function SecuritySettingsPage() {
  const { logoutAll } = useAuth();
  const navigate = useNavigate();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [revoking, setRevoking] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    userApi
      .securityStatus()
      .then((res) => setData(res.data))
      .catch((err) => setError(extractErrorMessage(err, 'Failed to load security settings.')))
      .finally(() => setLoading(false));
  }, []);

  const handleLogoutAll = async () => {
    setRevoking(true);
    try {
      await logoutAll();
      navigate('/login', {
        state: { registeredMessage: 'All active sessions have been revoked. Please sign in again.' },
      });
    } catch (err) {
      setError(extractErrorMessage(err, 'Could not revoke sessions.'));
      setRevoking(false);
    }
  };

  const status = data?.status;
  const sessions = data?.sessions || [];
  const recent = data?.recentActivity || [];

  return (
    <DashboardLayout>
      <div className="mx-auto max-w-5xl space-y-6">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">Security Settings</h1>
          <p className="mt-1 text-sm text-slate-400">
            Manage active sessions, password controls, and account lockout protections.
          </p>
        </div>

        {error && (
          <div className="glass-card border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
            {error}
          </div>
        )}

        {loading ? (
          <div className="glass-card flex items-center justify-center gap-3 p-12 text-slate-400">
            <Loader2 className="h-6 w-6 animate-spin text-cyber-electric" />
            Loading security settings...
          </div>
        ) : (
          <div className="grid gap-6">
            {/* Account Status & Lock Info */}
            <div className="glass-card p-6 flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
              <div className="space-y-1.5">
                <div className="flex items-center gap-2.5">
                  <ShieldCheck size={20} className="text-emerald-400" />
                  <h2 className="text-lg font-semibold text-white">Account &amp; Lockout Protection</h2>
                  <StatusBadge status={status?.isLocked ? 'Locked' : 'Active'} />
                </div>
                <p className="text-sm text-slate-400">
                  Failed attempts: <strong className="text-slate-200">{status?.failedAttempts ?? 0}</strong> /{' '}
                  {status?.maxAttempts ?? 3}. Automatic lock triggers after 3 consecutive failed
                  password attempts.
                </p>
              </div>
              <Link to="/change-password" className="btn-primary shrink-0">
                <KeyRound size={16} />
                Change Password
              </Link>
            </div>

            {/* Active Sessions */}
            <div className="glass-card overflow-hidden">
              <div className="flex flex-col justify-between gap-3 border-b border-navy-800 px-6 py-4 sm:flex-row sm:items-center">
                <div className="flex items-center gap-2.5">
                  <Smartphone size={18} className="text-cyber-electric" />
                  <div>
                    <h2 className="text-base font-semibold text-white">
                      Active Sessions ({sessions.length})
                    </h2>
                    <p className="text-xs text-slate-400">
                      Only SHA-256 token fingerprints are stored on the server.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={revoking}
                  onClick={handleLogoutAll}
                  className="btn-danger"
                >
                  {revoking ? <Loader2 size={15} className="animate-spin" /> : <LogOut size={15} />}
                  Logout From All Sessions
                </button>
              </div>

              <div className="divide-y divide-navy-800/80">
                {sessions.length === 0 ? (
                  <p className="p-6 text-sm text-slate-400">No active sessions found.</p>
                ) : (
                  sessions.map((s) => (
                    <div key={s.id} className="flex flex-wrap items-center justify-between gap-3 px-6 py-4">
                      <div className="space-y-0.5">
                        <p className="font-mono text-xs text-slate-200">
                          Token hash: <span className="text-cyber-electric">{s.tokenFingerprint}</span>
                          {s.isCurrent && (
                            <span className="ml-2 rounded-full bg-emerald-500/20 px-2 py-0.5 text-[10px] font-sans font-semibold text-emerald-300">
                              Current Session
                            </span>
                          )}
                        </p>
                        <p className="text-xs text-slate-400">
                          Created: {s.createdAt} UTC · Expires: {s.expiresAt} UTC
                        </p>
                      </div>
                      <Lock size={15} className="text-slate-500" />
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Recent Security Activity */}
            <div className="glass-card overflow-hidden">
              <div className="flex items-center justify-between border-b border-navy-800 px-6 py-4">
                <h2 className="text-base font-semibold text-white">Recent Security Activity</h2>
                <Link to="/login-history" className="text-xs font-semibold text-cyber-electric hover:underline">
                  View all →
                </Link>
              </div>
              <div className="divide-y divide-navy-800/80">
                {recent.map((r) => (
                  <div key={r.id} className="flex flex-wrap items-center justify-between gap-3 px-6 py-3.5 text-sm">
                    <div>
                      <p className="font-mono text-xs text-slate-200">{r.eventType}</p>
                      <p className="text-xs text-slate-400">
                        {r.timestamp} UTC · IP: {r.ipAddress || 'Unavailable'}
                      </p>
                    </div>
                    <StatusBadge status={r.status} />
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </DashboardLayout>
  );
}
