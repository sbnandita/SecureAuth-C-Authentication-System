import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Database,
  Fingerprint,
  KeyRound,
  Lock,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import Logo from '../components/Logo';
import { authApi } from '../services/api';

export default function LandingPage() {
  const [backendStatus, setBackendStatus] = useState(null);

  useEffect(() => {
    authApi
      .health()
      .then((res) => setBackendStatus(res.data))
      .catch(() => setBackendStatus(null));
  }, []);

  const features = [
    {
      icon: KeyRound,
      title: 'Argon2id Password Hashing',
      desc: 'Memory-hard cryptographic password hashing via libsodium protects every credential against GPU and brute-force cracking.',
    },
    {
      icon: ShieldAlert,
      title: '3-Attempt Account Lockout',
      desc: 'Consecutive failed login attempts are tracked in real time in SQLite and automatically lock accounts after the third failure.',
    },
    {
      icon: Activity,
      title: 'Real-Time Login Monitoring',
      desc: 'Every login, failure, lockout, logout, and password update is recorded to SQLite and an audit log file with zero plaintext passwords.',
    },
    {
      icon: Lock,
      title: 'HttpOnly Secure Sessions',
      desc: 'CSPRNG 256-bit session tokens are SHA-256 hashed before storage and delivered exclusively through HttpOnly SameSite cookies.',
    },
    {
      icon: Database,
      title: 'Parameterized SQLite Queries',
      desc: 'Every database interaction uses prepared statements with bound parameters, neutralizing SQL injection by design.',
    },
    {
      icon: Cpu,
      title: 'Native C REST Backend',
      desc: 'Authentication business logic runs in modular C11 code powered by Mongoose HTTP server, cJSON, SQLite3, and libsodium.',
    },
  ];

  const stats = [
    { label: 'Hash Algorithm', value: 'Argon2id', sub: 'libsodium memory-hard KDF' },
    { label: 'Lockout Threshold', value: `${backendStatus?.maxFailedAttempts ?? 3} Tries`, sub: 'Automatic account protection' },
    { label: 'Session Entropy', value: '256-bit', sub: 'SHA-256 hashed server-side' },
    { label: 'Backend Engine', value: 'C11 + SQLite', sub: backendStatus ? 'API Live & Connected' : 'Ready to launch' },
  ];

  return (
    <div className="min-h-screen flex flex-col">
      {/* Navigation Bar */}
      <header className="sticky top-0 z-30 border-b border-navy-800/80 bg-navy-950/80 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
          <Link to="/">
            <Logo size="sm" />
          </Link>

          <nav className="hidden items-center gap-7 text-sm font-medium text-slate-300 md:flex">
            <a href="#home" className="transition hover:text-white">Home</a>
            <a href="#features" className="transition hover:text-white">Features</a>
            <a href="#security" className="transition hover:text-white">Security</a>
            <a href="#about" className="transition hover:text-white">About</a>
          </nav>

          <div className="flex items-center gap-2.5">
            <Link to="/login" className="btn-secondary !px-4 !py-2">
              Login
            </Link>
            <Link to="/register" className="btn-primary !px-4 !py-2">
              Register
            </Link>
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section id="home" className="relative overflow-hidden py-20 sm:py-28">
        <div className="cyber-grid pointer-events-none absolute inset-0 opacity-60" />
        <div className="pointer-events-none absolute -top-32 left-1/2 h-96 w-[700px] -translate-x-1/2 rounded-full bg-cyber-blue/15 blur-3xl" />

        <div className="relative mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="grid items-center gap-12 lg:grid-cols-12">
            <div className="lg:col-span-7 space-y-7">
              <div className="inline-flex items-center gap-2 rounded-full border border-cyber-blue/35 bg-cyber-blue/10 px-4 py-1.5 text-xs font-semibold text-cyber-electric">
                <ShieldCheck size={14} />
                College C Programming Mini Project · Real-World Cybersecurity
              </div>

              <h1 className="text-4xl font-extrabold leading-tight tracking-tight text-white sm:text-5xl lg:text-6xl">
                Your Digital Identity.{' '}
                <span className="bg-gradient-to-r from-cyber-electric via-cyber-blue to-cyber-purple bg-clip-text text-transparent">
                  Protected.
                </span>
              </h1>

              <p className="max-w-2xl text-base leading-relaxed text-slate-300 sm:text-lg">
                Experience smarter authentication with intelligent password security, account
                protection and real-time login monitoring — engineered end-to-end with a modular C
                REST API, SQLite database, and Argon2id hashing.
              </p>

              <div className="flex flex-wrap gap-4 pt-1">
                <Link to="/register" className="btn-primary !px-7 !py-3 text-base">
                  Get Started
                  <ArrowRight size={18} />
                </Link>
                <a href="#security" className="btn-secondary !px-7 !py-3 text-base">
                  Explore Security
                </a>
              </div>

              <div className="flex flex-wrap items-center gap-6 pt-3 text-xs text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 size={14} className="text-emerald-400" />
                  Zero plaintext storage
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 size={14} className="text-emerald-400" />
                  SQL injection immune
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <CheckCircle2 size={14} className="text-emerald-400" />
                  Role-based admin console
                </span>
              </div>
            </div>

            {/* Interactive Security Preview Card */}
            <div className="lg:col-span-5">
              <div className="glass-card relative overflow-hidden p-6 shadow-glow">
                <div className="mb-5 flex items-center justify-between">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-cyber-blue/20 text-cyber-electric">
                      <Fingerprint size={20} />
                    </div>
                    <div>
                      <p className="text-sm font-semibold text-white">Live Security Pipeline</p>
                      <p className="text-xs text-slate-400">C Backend Verification Flow</p>
                    </div>
                  </div>
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                      backendStatus
                        ? 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
                        : 'border-amber-500/35 bg-amber-500/15 text-amber-300'
                    }`}
                  >
                    {backendStatus ? 'Backend Online' : 'Standalone View'}
                  </span>
                </div>

                <div className="space-y-3 font-mono text-xs">
                  <div className="rounded-xl border border-navy-700 bg-navy-900/90 p-3.5">
                    <p className="text-slate-400">// 1. Password Policy Check (security.c)</p>
                    <p className="mt-1 text-emerald-300">validatePasswordPolicy(pw) → SA_OK</p>
                  </div>
                  <div className="rounded-xl border border-navy-700 bg-navy-900/90 p-3.5">
                    <p className="text-slate-400">// 2. Argon2id Cryptographic Hash (libsodium)</p>
                    <p className="mt-1 text-cyber-electric">$argon2id$v=19$m=65536,t=2,p=1$...</p>
                  </div>
                  <div className="rounded-xl border border-navy-700 bg-navy-900/90 p-3.5">
                    <p className="text-slate-400">// 3. Parameterized SQLite Persistence</p>
                    <p className="mt-1 text-purple-300">sqlite3_prepare_v2() + sqlite3_bind_*()</p>
                  </div>
                  <div className="rounded-xl border border-navy-700 bg-navy-900/90 p-3.5">
                    <p className="text-slate-400">// 4. Audit Trail (SQLite + FILE *)</p>
                    <p className="mt-1 text-slate-200">fopen("logs/login_activity.log", "a")</p>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Account Security Statistics */}
          <div className="mt-16 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {stats.map((s) => (
              <div key={s.label} className="glass-card p-5 text-center sm:text-left">
                <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{s.label}</p>
                <p className="mt-1 text-2xl font-bold text-white">{s.value}</p>
                <p className="mt-0.5 text-xs text-slate-400">{s.sub}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Features Section */}
      <section id="features" className="border-t border-navy-800/70 py-20">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-2xl text-center">
            <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">
              Defense-in-Depth Authentication Features
            </h2>
            <p className="mt-3 text-slate-400">
              Built to satisfy both rigorous cybersecurity standards and every mandatory C programming
              concept required for academic evaluation.
            </p>
          </div>

          <div className="mt-12 grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
            {features.map(({ icon: Icon, title, desc }) => (
              <div key={title} className="glass-card-hover p-6">
                <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-cyber-blue/30 bg-gradient-to-br from-cyber-blue/20 to-cyber-purple/20 text-cyber-electric">
                  <Icon size={22} />
                </div>
                <h3 className="text-lg font-semibold text-white">{title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Password Protection Explanation */}
      <section id="security" className="border-t border-navy-800/70 bg-navy-900/40 py-20">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="grid items-center gap-12 lg:grid-cols-2">
            <div className="space-y-5">
              <div className="inline-flex items-center gap-2 rounded-full border border-cyber-purple/35 bg-cyber-purple/10 px-3.5 py-1 text-xs font-semibold text-purple-300">
                <Shield size={13} />
                How SecureAuth Protects Every Password
              </div>
              <h2 className="text-3xl font-bold tracking-tight text-white">
                Zero Plaintext. Zero Shortcuts.
              </h2>
              <p className="text-slate-300 leading-relaxed">
                When you register or update your password, the C backend validates your password
                complexity against strict security policy rules, checks your password history to
                prevent reuse, and hashes it using <strong className="text-white">Argon2id</strong>{' '}
                with a unique cryptographic salt per user.
              </p>

              <ul className="space-y-3 pt-2 text-sm text-slate-300">
                {[
                  'Password analyzer runs strictly in your browser — never sent or logged.',
                  'Consecutive login failures trigger automatic account lockout after 3 attempts.',
                  'Changing your password immediately invalidates all other active sessions.',
                  'Administrator endpoints enforce strict server-side role-based access control.',
                ].map((item) => (
                  <li key={item} className="flex items-start gap-2.5">
                    <CheckCircle2 size={16} className="mt-0.5 shrink-0 text-emerald-400" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>

              <div className="pt-2">
                <Link to="/password-analyzer-public" className="btn-secondary">
                  Try Local Password Analyzer
                  <ArrowRight size={16} />
                </Link>
              </div>
            </div>

            <div className="glass-card p-6 space-y-4">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <Terminal size={16} className="text-cyber-electric" />
                Mandatory C Programming Architecture
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
                {[
                  { title: 'Arrays & Pointers', desc: 'User & activity buffers passed cleanly via struct/string pointers.' },
                  { title: 'Structures', desc: 'struct User, struct LoginAttempt, struct AccountStatus.' },
                  { title: 'Union', desc: 'union AuthenticationMethod with enum AuthMethodType tag.' },
                  { title: 'File Handling', desc: 'FILE * audit logs via fopen(), fprintf(), fgets(), fclose().' },
                  { title: 'Storage Classes', desc: 'auto, register, static counter, and extern shared config.' },
                  { title: 'Modular Code', desc: 'registration.c, authentication.c, security.c, reports.c, api.c.' },
                ].map((item) => (
                  <div key={item.title} className="rounded-xl border border-navy-700 bg-navy-900/80 p-3.5">
                    <p className="font-semibold text-cyber-electric">{item.title}</p>
                    <p className="mt-1 text-slate-400">{item.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* About / Footer */}
      <footer id="about" className="mt-auto border-t border-navy-800 bg-navy-950 py-12">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <div className="flex flex-col justify-between gap-8 md:flex-row md:items-center">
            <div className="space-y-2">
              <Logo size="sm" showTagline />
              <p className="max-w-md text-xs leading-relaxed text-slate-400">
                Project 17: SecureAuth — Password Security and User Authentication System. Developed
                as a College C Programming Mini Project combining C11, Mongoose, SQLite3, libsodium
                (Argon2id), and React.
              </p>
            </div>
            <div className="flex flex-wrap gap-6 text-sm text-slate-400">
              <Link to="/login" className="hover:text-white">Login</Link>
              <Link to="/register" className="hover:text-white">Register</Link>
              <Link to="/password-analyzer-public" className="hover:text-white">Analyzer</Link>
              <a href="#features" className="hover:text-white">Features</a>
            </div>
          </div>
          <div className="mt-8 border-t border-navy-800 pt-6 text-center text-xs text-slate-500">
            © {new Date().getFullYear()} SecureAuth · Educational Cybersecurity &amp; C Systems Engineering Project
          </div>
        </div>
      </footer>
    </div>
  );
}
