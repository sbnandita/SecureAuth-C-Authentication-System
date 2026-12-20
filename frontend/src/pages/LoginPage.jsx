import React, { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  ShieldAlert,
  User,
} from 'lucide-react';
import Logo from '../components/Logo';
import { useAuth } from '../context/AuthContext';
import { extractErrorMessage } from '../services/api';

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const registeredMsg = location.state?.registeredMessage || '';

  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [lockedNotice, setLockedNotice] = useState(false);
  const [remainingAttempts, setRemainingAttempts] = useState(null);
  const [showForgotModal, setShowForgotModal] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLockedNotice(false);
    setRemainingAttempts(null);

    if (!identifier.trim() || !password) {
      setError('Please enter your username/email and password.');
      return;
    }

    setSubmitting(true);
    try {
      const data = await login({ identifier: identifier.trim(), password, rememberMe });
      const target =
        location.state?.from?.pathname || (data?.user?.role === 'admin' ? '/admin' : '/dashboard');
      navigate(target, { replace: true });
    } catch (err) {
      const status = err?.response?.status;
      const msg = extractErrorMessage(err, 'Invalid username/email or password.');
      const remaining = err?.response?.data?.remainingAttempts;

      setError(msg);
      if (status === 423) {
        setLockedNotice(true);
        setRemainingAttempts(0);
      } else if (typeof remaining === 'number' && remaining >= 0) {
        setRemainingAttempts(remaining);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center px-4 py-10">
      <div className="w-full max-w-md">
        <div className="mb-6 flex justify-center">
          <Link to="/">
            <Logo size="md" showTagline />
          </Link>
        </div>

        <div className="glass-card p-6 sm:p-8">
          <div className="mb-6 text-center">
            <h1 className="text-2xl font-bold text-white">Welcome Back</h1>
            <p className="mt-1.5 text-sm text-slate-400">
              Sign in securely with your username or email address.
            </p>
          </div>

          {registeredMsg && !error && (
            <div className="mb-5 flex items-start gap-2.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3.5 text-sm text-emerald-200">
              <CheckCircle2 size={18} className="mt-0.5 shrink-0 text-emerald-400" />
              <span>{registeredMsg}</span>
            </div>
          )}

          {error && (
            <div
              className={`mb-5 flex items-start gap-2.5 rounded-xl border p-3.5 text-sm ${
                lockedNotice
                  ? 'border-amber-500/45 bg-amber-500/15 text-amber-200'
                  : 'border-rose-500/35 bg-rose-500/10 text-rose-200'
              }`}
            >
              {lockedNotice ? (
                <ShieldAlert size={18} className="mt-0.5 shrink-0 text-amber-400" />
              ) : (
                <AlertCircle size={18} className="mt-0.5 shrink-0 text-rose-400" />
              )}
              <div className="space-y-1">
                <p className="font-medium">{lockedNotice ? 'Account Locked' : 'Authentication Failed'}</p>
                <p className="text-xs opacity-90">{error}</p>
                {typeof remainingAttempts === 'number' && !lockedNotice && (
                  <p className="text-xs font-semibold text-amber-300">
                    Remaining attempts before automatic lock: {remainingAttempts}
                  </p>
                )}
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">
                Username or Email
              </label>
              <div className="relative">
                <User size={16} className="absolute left-3.5 top-3 text-slate-500" />
                <input
                  type="text"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder="Enter username or email"
                  className="input-field pl-10"
                  autoComplete="username"
                  required
                />
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Password</label>
              <div className="relative">
                <Lock size={16} className="absolute left-3.5 top-3 text-slate-500" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="input-field pl-10 pr-10"
                  autoComplete="current-password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-3 top-2.5 text-slate-400 hover:text-white"
                  aria-label="Toggle password visibility"
                >
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
            </div>

            <div className="flex items-center justify-between text-xs">
              <label className="inline-flex cursor-pointer items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  className="h-4 w-4 rounded border-navy-600 bg-navy-900 text-cyber-blue focus:ring-cyber-blue"
                />
                Remember me (7-day session)
              </label>
              <button
                type="button"
                onClick={() => setShowForgotModal(true)}
                className="font-medium text-cyber-electric hover:underline"
              >
                Forgot password?
              </button>
            </div>

            <button type="submit" disabled={submitting} className="btn-primary w-full py-3">
              {submitting ? (
                <>
                  <Loader2 size={18} className="animate-spin" />
                  Verifying Credentials...
                </>
              ) : (
                'Login'
              )}
            </button>
          </form>

          <p className="mt-6 text-center text-sm text-slate-400">
            Don&apos;t have an account?{' '}
            <Link to="/register" className="font-semibold text-cyber-electric hover:underline">
              Create Secure Account
            </Link>
          </p>
        </div>

        {/* Forgot Password Guidance Modal */}
        {showForgotModal && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
            <div className="glass-card max-w-sm p-6 space-y-4">
              <h2 className="text-lg font-bold text-white">Password &amp; Lockout Recovery</h2>
              <p className="text-sm text-slate-300 leading-relaxed">
                For security, SecureAuth never reveals account existence or emails plaintext
                passwords. If your account is locked after 3 failed attempts, contact a system
                administrator to unlock it from the Admin Console.
              </p>
              <p className="text-xs text-slate-400">
                If you know your current password, sign in and update it via{' '}
                <strong className="text-slate-200">Change Password</strong>.
              </p>
              <button
                type="button"
                onClick={() => setShowForgotModal(false)}
                className="btn-primary w-full"
              >
                Got it
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
