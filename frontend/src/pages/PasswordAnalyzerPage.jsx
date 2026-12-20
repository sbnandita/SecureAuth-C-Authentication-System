import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  CheckCircle2,
  Eye,
  EyeOff,
  Lightbulb,
  Lock,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import DashboardLayout from '../layouts/DashboardLayout';
import Logo from '../components/Logo';
import { analyzePassword } from '../utils/passwordUtils';

function AnalyzerContent() {
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const analysis = analyzePassword(password);

  const checks = [
    { label: 'Password Length (8+ characters)', passed: analysis.hasMinLength, value: `${analysis.length} chars` },
    { label: 'Uppercase Letter (A-Z)', passed: analysis.hasUpper, value: analysis.hasUpper ? 'Present' : 'Missing' },
    { label: 'Lowercase Letter (a-z)', passed: analysis.hasLower, value: analysis.hasLower ? 'Present' : 'Missing' },
    { label: 'Numeric Digit (0-9)', passed: analysis.hasDigit, value: analysis.hasDigit ? 'Present' : 'Missing' },
    { label: 'Special Character (!@#$...)', passed: analysis.hasSpecial, value: analysis.hasSpecial ? 'Present' : 'Missing' },
  ];

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white sm:text-3xl">Password Security Analyzer</h1>
        <p className="mt-1 text-sm text-slate-400">
          Real-time local analysis. Inputs stay strictly in your browser — never transmitted, saved,
          or logged.
        </p>
      </div>

      <div className="glass-card p-6 sm:p-8 space-y-6">
        <div>
          <label className="mb-2 block text-sm font-medium text-slate-200">
            Test a Password Locally
          </label>
          <div className="relative">
            <Lock size={18} className="absolute left-4 top-3.5 text-slate-500" />
            <input
              type={showPassword ? 'text' : 'password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Type a password to analyze its strength..."
              className="input-field py-3 pl-11 pr-12 text-base font-mono"
              autoComplete="off"
              spellCheck={false}
            />
            <button
              type="button"
              onClick={() => setShowPassword((v) => !v)}
              className="absolute right-3.5 top-3 text-slate-400 hover:text-white"
              aria-label="Toggle password visibility"
            >
              {showPassword ? <EyeOff size={20} /> : <Eye size={20} />}
            </button>
          </div>
          <p className="mt-2 flex items-center gap-1.5 text-xs text-emerald-300/90">
            <ShieldCheck size={14} />
            Zero network requests are made from this analyzer.
          </p>
        </div>

        {/* Strength Progress Bar */}
        <div className="space-y-2">
          <div className="flex items-center justify-between text-sm">
            <span className="font-medium text-slate-300">Overall Strength</span>
            <span className={`font-bold ${password ? analysis.textColor : 'text-slate-500'}`}>
              {password ? `${analysis.level} · ${analysis.score}/100` : 'Waiting for input'}
            </span>
          </div>
          <div className="h-3 w-full overflow-hidden rounded-full bg-navy-800">
            <div
              className={`h-full rounded-full transition-all duration-300 ${password ? analysis.color : 'bg-navy-700'}`}
              style={{ width: `${password ? analysis.score : 0}%` }}
            />
          </div>
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Length: {analysis.length} characters</span>
            <span>Estimated Entropy: ~{analysis.entropyBits} bits</span>
          </div>
        </div>

        {/* Requirements Checklist */}
        <div className="grid gap-3 sm:grid-cols-2">
          {checks.map((item) => (
            <div
              key={item.label}
              className={`flex items-center justify-between rounded-xl border p-3.5 transition ${
                item.passed
                  ? 'border-emerald-500/30 bg-emerald-500/10'
                  : 'border-navy-700 bg-navy-900/70'
              }`}
            >
              <div className="flex items-center gap-2.5 text-sm">
                {item.passed ? (
                  <CheckCircle2 size={18} className="shrink-0 text-emerald-400" />
                ) : (
                  <XCircle size={18} className="shrink-0 text-slate-500" />
                )}
                <span className={item.passed ? 'text-emerald-100' : 'text-slate-300'}>
                  {item.label}
                </span>
              </div>
              <span className="text-xs font-mono text-slate-400">{item.value}</span>
            </div>
          ))}
        </div>

        {/* Suggestions */}
        <div className="rounded-xl border border-cyber-blue/25 bg-cyber-blue/5 p-5 space-y-2.5">
          <div className="flex items-center gap-2 text-sm font-semibold text-cyber-electric">
            <Lightbulb size={16} />
            Improvement Suggestions
          </div>
          {!password ? (
            <p className="text-xs text-slate-400">
              Start typing a candidate password above to receive actionable security tips.
            </p>
          ) : analysis.suggestions.length === 0 ? (
            <p className="text-xs text-emerald-300">
              Outstanding! This password meets all policy rules and achieves strong length and
              entropy.
            </p>
          ) : (
            <ul className="list-disc space-y-1 pl-5 text-xs text-slate-300">
              {analysis.suggestions.map((tip) => (
                <li key={tip}>{tip}</li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}

export default function PasswordAnalyzerPage({ isPublic = false }) {
  if (isPublic) {
    return (
      <div className="min-h-screen flex flex-col">
        <header className="border-b border-navy-800 bg-navy-950/80 backdrop-blur-xl">
          <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
            <Link to="/">
              <Logo size="sm" />
            </Link>
            <div className="flex items-center gap-2.5">
              <Link to="/login" className="btn-secondary !px-4 !py-2">Login</Link>
              <Link to="/register" className="btn-primary !px-4 !py-2">Register</Link>
            </div>
          </div>
        </header>
        <main className="flex-1 px-4 py-10 sm:px-6">
          <AnalyzerContent />
        </main>
      </div>
    );
  }

  return (
    <DashboardLayout>
      <AnalyzerContent />
    </DashboardLayout>
  );
}
