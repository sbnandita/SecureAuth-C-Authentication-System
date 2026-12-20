import React, { useEffect, useState } from 'react';
import { Calendar, Loader2, Mail, Shield, User } from 'lucide-react';
import DashboardLayout from '../layouts/DashboardLayout';
import StatusBadge from '../components/StatusBadge';
import { extractErrorMessage, userApi } from '../services/api';

export default function ProfilePage() {
  const [profile, setProfile] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    userApi
      .profile()
      .then((res) => setProfile(res.data))
      .catch((err) => setError(extractErrorMessage(err, 'Failed to load profile.')))
      .finally(() => setLoading(false));
  }, []);

  const user = profile?.user;

  return (
    <DashboardLayout>
      <div className="mx-auto max-w-3xl space-y-6">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">My Profile</h1>
          <p className="mt-1 text-sm text-slate-400">
            Account details retrieved live from the SecureAuth SQLite database.
          </p>
        </div>

        {loading ? (
          <div className="glass-card flex items-center justify-center gap-3 p-12 text-slate-400">
            <Loader2 className="h-6 w-6 animate-spin text-cyber-electric" />
            Loading profile...
          </div>
        ) : error ? (
          <div className="glass-card border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
            {error}
          </div>
        ) : (
          <div className="glass-card p-6 sm:p-8 space-y-6">
            <div className="flex flex-wrap items-center gap-4 border-b border-navy-800 pb-6">
              <div className="flex h-16 w-16 items-center justify-center rounded-2xl bg-gradient-to-br from-cyber-blue to-cyber-purple text-2xl font-bold text-white uppercase shadow-glow">
                {(user?.fullName || user?.username || 'U').charAt(0)}
              </div>
              <div className="space-y-1">
                <h2 className="text-xl font-bold text-white">{user?.fullName}</h2>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm text-slate-400">@{user?.username}</span>
                  <StatusBadge status={user?.isLocked ? 'Locked' : 'Active'} />
                  <span className="rounded-full border border-cyber-purple/35 bg-cyber-purple/15 px-2.5 py-0.5 text-xs font-medium capitalize text-purple-300">
                    {user?.role}
                  </span>
                </div>
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2 text-sm">
              <div className="rounded-xl border border-navy-700 bg-navy-900/70 p-4">
                <p className="flex items-center gap-2 text-xs text-slate-400">
                  <Mail size={14} /> Email Address
                </p>
                <p className="mt-1 font-medium text-white">{user?.email}</p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-900/70 p-4">
                <p className="flex items-center gap-2 text-xs text-slate-400">
                  <User size={14} /> Account ID
                </p>
                <p className="mt-1 font-mono text-white">#{user?.id}</p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-900/70 p-4">
                <p className="flex items-center gap-2 text-xs text-slate-400">
                  <Calendar size={14} /> Member Since (UTC)
                </p>
                <p className="mt-1 font-mono text-xs text-slate-200">{user?.createdAt}</p>
              </div>
              <div className="rounded-xl border border-navy-700 bg-navy-900/70 p-4">
                <p className="flex items-center gap-2 text-xs text-slate-400">
                  <Shield size={14} /> Successful / Failed Logins
                </p>
                <p className="mt-1 font-mono text-white">
                  {profile?.successfulLogins ?? 0} / {profile?.failedLogins ?? 0}
                </p>
              </div>
            </div>
          </div>
        )}
      </div>
    </DashboardLayout>
  );
}
