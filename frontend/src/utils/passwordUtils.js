/*
 * Client-side password analyzer.
 * Runs 100% locally in the browser — analyzer inputs are NEVER transmitted
 * to the server, saved, or logged.
 */
export function analyzePassword(password = '') {
  const length = password.length;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSpecial = /[^A-Za-z0-9]/.test(password);
  const hasMinLength = length >= 8;

  let score = 0;
  if (hasMinLength) score += 25;
  if (length >= 12) score += 15;
  if (length >= 16) score += 10;
  if (hasUpper) score += 12;
  if (hasLower) score += 12;
  if (hasDigit) score += 13;
  if (hasSpecial) score += 13;
  if (score > 100) score = 100;

  let level = 'Very Weak';
  let color = 'bg-rose-500';
  let textColor = 'text-rose-400';

  if (!password) {
    level = 'Very Weak';
  } else if (score < 25) {
    level = 'Very Weak';
    color = 'bg-rose-500';
    textColor = 'text-rose-400';
  } else if (score < 50) {
    level = 'Weak';
    color = 'bg-orange-500';
    textColor = 'text-orange-400';
  } else if (score < 70) {
    level = 'Medium';
    color = 'bg-amber-400';
    textColor = 'text-amber-300';
  } else if (score < 90) {
    level = 'Strong';
    color = 'bg-cyber-blue';
    textColor = 'text-cyber-electric';
  } else {
    level = 'Very Strong';
    color = 'bg-emerald-400';
    textColor = 'text-emerald-300';
  }

  const meetsPolicy = hasMinLength && hasUpper && hasLower && hasDigit && hasSpecial;

  const suggestions = [];
  if (!hasMinLength) suggestions.push('Use at least 8 characters (12+ recommended).');
  if (!hasUpper) suggestions.push('Include at least one uppercase letter (A-Z).');
  if (!hasLower) suggestions.push('Include at least one lowercase letter (a-z).');
  if (!hasDigit) suggestions.push('Add at least one number (0-9).');
  if (!hasSpecial) suggestions.push('Add at least one special character (e.g., !@#$%^&*).');
  if (meetsPolicy && length < 12) {
    suggestions.push('Increase length to 12+ characters to reach Very Strong protection.');
  }
  if (/(.)\1{2,}/.test(password)) {
    suggestions.push('Avoid repeating the same character three or more times in a row.');
  }
  if (/(1234|abcd|qwerty|password|admin)/i.test(password)) {
    suggestions.push('Avoid common dictionary words or predictable sequences.');
  }

  const charsetSize =
    (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDigit ? 10 : 0) + (hasSpecial ? 32 : 0);
  const entropyBits =
    length > 0 && charsetSize > 0 ? Math.round(length * Math.log2(charsetSize)) : 0;

  return {
    score,
    level,
    color,
    textColor,
    length,
    hasMinLength,
    hasUpper,
    hasLower,
    hasDigit,
    hasSpecial,
    meetsPolicy,
    entropyBits,
    suggestions,
  };
}

export function isValidEmail(email = '') {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim());
}

export function isValidUsername(username = '') {
  return /^[A-Za-z][A-Za-z0-9_.-]{2,31}$/.test(username.trim());
}
