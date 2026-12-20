import React from 'react';
import { Check, X } from 'lucide-react';
import { analyzePassword } from '../utils/passwordUtils';

export default function PasswordStrengthMeter({ password, showChecklist = true }) {
  const analysis = analyzePassword(password);

  const rules = [
    { label: 'Minimum 8 characters', passed: analysis.hasMinLength },
    { label: 'Uppercase letter (A-Z)', passed: analysis.hasUpper },
    { label: 'Lowercase letter (a-z)', passed: analysis.hasLower },
    { label: 'Number (0-9)', passed: analysis.hasDigit },
    { label: 'Special character (!@#$...)', passed: analysis.hasSpecial },
  ];

  return (
    <div className="space-y-3">
      <div className="space-y-1.5">
        <div className="flex items-center justify-between text-xs">
          <span className="text-slate-400">Password Strength</span>
          <span className={`font-semibold ${password ? analysis.textColor : 'text-slate-500'}`}>
            {password ? `${analysis.level} (${analysis.score}%)` : 'Not entered'}
          </span>
        </div>
        <div className="h-2 w-full overflow-hidden rounded-full bg-navy-800">
          <div
            className={`h-full rounded-full transition-all duration-300 ${password ? analysis.color : 'bg-navy-700'}`}
            style={{ width: `${password ? analysis.score : 0}%` }}
          />
        </div>
      </div>

      {showChecklist && (
        <ul className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
          {rules.map((rule) => (
            <li
              key={rule.label}
              className={`flex items-center gap-2 text-xs transition-colors ${
                rule.passed ? 'text-emerald-300' : 'text-slate-400'
              }`}
            >
              <span
                className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full ${
                  rule.passed ? 'bg-emerald-500/20 text-emerald-300' : 'bg-navy-800 text-slate-500'
                }`}
              >
                {rule.passed ? <Check size={10} strokeWidth={3} /> : <X size={10} />}
              </span>
              {rule.label}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
