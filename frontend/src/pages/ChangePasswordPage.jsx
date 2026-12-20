import React, { useState } from 'react';
import { AlertCircle, CheckCircle2, Eye, EyeOff, KeyRound, Loader2, Lock } from 'lucide-react';
import DashboardLayout from '../layouts/DashboardLayout';
import PasswordStrengthMeter from '../components/PasswordStrengthMeter';
import { authApi, extractErrorMessage } from '../services/api';
import { analyzePassword } from '../utils/passwordUtils';

export default function ChangePasswordPage() {
  const [form, setForm] = useState({
    currentPassword: '',
    newPassword: '',
    confirmNewPassword: '',
  });
  const [show, setShow] = useState({ current: false, next: false, confirm: false });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const analysis = analyzePassword(form.newPassword);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');

    if (!form.currentPassword) {
      setError('Please enter your current password.');
      return;
    }
    if (!analysis.meetsPolicy) {
      setError('Your new password must satisfy all security requirements.');
      return;
    }
    if (form.newPassword !== form.confirmNewPassword) {
      setError('New password and confirmation do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const { data } = await authApi.changePassword(form);
      setSuccess(
        data?.message ||
          'Password changed successfully. All other active sessions have been signed out.'
      );
      setForm({ currentPassword: '', newPassword: '', confirmNewPassword: '' });
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to change password.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <DashboardLayout>
      <div className="mx-auto max-w-2xl space-y-6">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">Change Password</h1>
          <p className="mt-1 text-sm text-slate-400">
            Updates your Argon2id password hash, enforces password history, and revokes all other
            active sessions.
          </p>
        </div>

        <div className="glass-card p-6 sm:p-8">
          {error && (
            <div className="mb-5 flex items-start gap-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 p-3.5 text-sm text-rose-200">
              <AlertCircle size={18} className="mt-0.5 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {success && (
            <div className="mb-5 flex items-start gap-2.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3.5 text-sm text-emerald-200">
              <CheckCircle2 size={18} className="mt-0.5 shrink-0 text-emerald-400" />
              <span>{success}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-5">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">
                Current Password
              </label>
              <div className="relative">
                <Lock size={16} className="absolute left-3.5 top-3 text-slate-500" />
                <input
                  type={show.current ? 'text' : 'password'}
                  value={form.currentPassword}
                  onChange={(e) => setForm((p) => ({ ...p, currentPassword: e.target.value }))}
                  placeholder="Enter current password"
                  className="input-field pl-10 pr-10"
                  autoComplete="current-password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShow((s) => ({ ...s, current: !s.current }))}
                  className="absolute right-3 top-2.5 text-slate-400 hover:text-white"
                  aria-label="Toggle current password visibility"
                >
                  {show.current ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">
                New Password
              </label>
              <div className="relative">
                <KeyRound size={16} className="absolute left-3.5 top-3 text-slate-500" />
                <input
                  type={show.next ? 'text' : 'password'}
                  value={form.newPassword}
                  onChange={(e) => setForm((p) => ({ ...p, newPassword: e.target.value }))}
                  placeholder="Enter new strong password"
                  className="input-field pl-10 pr-10"
                  autoComplete="new-password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShow((s) => ({ ...s, next: !s.next }))}
                  className="absolute right-3 top-2.5 text-slate-400 hover:text-white"
                  aria-label="Toggle new password visibility"
                >
                  {show.next ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
            </div>

            <div className="rounded-xl border border-navy-700/80 bg-navy-900/70 p-4">
              <PasswordStrengthMeter password={form.newPassword} />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">
                Confirm New Password
              </label>
              <div className="relative">
                <KeyRound size={16} className="absolute left-3.5 top-3 text-slate-500" />
                <input
                  type={show.confirm ? 'text' : 'password'}
                  value={form.confirmNewPassword}
                  onChange={(e) => setForm((p) => ({ ...p, confirmNewPassword: e.target.value }))}
                  placeholder="Re-enter new password"
                  className="input-field pl-10 pr-10"
                  autoComplete="new-password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShow((s) => ({ ...s, confirm: !s.confirm }))}
                  className="absolute right-3 top-2.5 text-slate-400 hover:text-white"
                  aria-label="Toggle confirm password visibility"
                >
                  {show.confirm ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
            </div>

            <button type="submit" disabled={submitting} className="btn-primary w-full py-3">
              {submitting ? (
                <>
                  <Loader2 size={18} className="animate-spin" />
                  Updating Password Hash...
                </>
              ) : (
                'Update Password Securely'
              )}
            </button>
          </form>
        </div>
      </div>
    </DashboardLayout>
  );
}
