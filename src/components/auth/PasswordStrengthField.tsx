import { useState } from 'react';
import { Check, Eye, EyeOff, X } from 'lucide-react';
import { evaluatePasswordStrength } from '../../utils/passwordStrength';

interface PasswordInputProps {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  autoComplete?: string;
  required?: boolean;
  showStrength?: boolean;
  confirmValue?: string;
  onConfirmChange?: (value: string) => void;
  confirmId?: string;
  confirmLabel?: string;
}

export function PasswordFieldGroup({
  id,
  label,
  value,
  onChange,
  placeholder = 'Enter password',
  autoComplete = 'current-password',
  required = true,
  showStrength = false,
  confirmValue,
  onConfirmChange,
  confirmId = `${id}-confirm`,
  confirmLabel = 'Confirm Password',
}: PasswordInputProps) {
  const [visible, setVisible] = useState(false);
  const [confirmVisible, setConfirmVisible] = useState(false);

  const strength = showStrength ? evaluatePasswordStrength(value) : null;
  const hasConfirm = typeof confirmValue === 'string' && typeof onConfirmChange === 'function';
  const confirmMismatch = hasConfirm && confirmValue.length > 0 && confirmValue !== value;

  const barColor =
    strength?.label === 'Hardened'
      ? 'bg-emerald-400'
      : strength?.label === 'Strong'
        ? 'bg-cyan-400'
        : strength?.label === 'Fair'
          ? 'bg-amber-400'
          : 'bg-rose-400';

  const labelColor =
    strength?.label === 'Hardened'
      ? 'text-emerald-300'
      : strength?.label === 'Strong'
        ? 'text-cyan-300'
        : strength?.label === 'Fair'
          ? 'text-amber-300'
          : 'text-rose-300';

  return (
    <div className="space-y-3">
      <div>
        <label htmlFor={id} className="block text-xs font-medium text-slate-300 mb-1.5">
          {label}
        </label>
        <div className="relative">
          <input
            id={id}
            type={visible ? 'text' : 'password'}
            required={required}
            autoComplete={autoComplete}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder={placeholder}
            className="w-full px-3 py-2.5 pr-10 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />
          <button
            type="button"
            onClick={() => setVisible((prev) => !prev)}
            aria-label={visible ? `Hide ${label}` : `Show ${label}`}
            className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-100"
          >
            {visible ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {showStrength && strength && (
        <div className="p-3 rounded-md bg-[#070B14] border border-slate-800 space-y-2.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="text-slate-400">Password Strength Policy</span>
            <span className={`font-mono font-semibold ${labelColor}`}>
              {strength.label} ({strength.score}%)
            </span>
          </div>
          <div className="h-1.5 w-full bg-slate-800 rounded-sm overflow-hidden">
            <div
              className={`h-full transition-all duration-200 ${barColor}`}
              style={{ width: `${Math.max(value ? 12 : 0, strength.score)}%` }}
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px]">
            {[
              { ok: strength.checks.min_length, text: '10+ characters' },
              { ok: strength.checks.has_uppercase, text: 'Uppercase letter' },
              { ok: strength.checks.has_lowercase, text: 'Lowercase letter' },
              { ok: strength.checks.has_number, text: 'Digit (0-9)' },
              { ok: strength.checks.has_special, text: 'Special character' },
            ].map((item) => (
              <div
                key={item.text}
                className={`flex items-center gap-1.5 ${item.ok ? 'text-emerald-300' : 'text-slate-500'}`}
              >
                {item.ok ? (
                  <Check className="w-3 h-3 shrink-0" aria-hidden="true" />
                ) : (
                  <X className="w-3 h-3 shrink-0" aria-hidden="true" />
                )}
                <span>{item.text}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {hasConfirm && (
        <div>
          <label htmlFor={confirmId} className="block text-xs font-medium text-slate-300 mb-1.5">
            {confirmLabel}
          </label>
          <div className="relative">
            <input
              id={confirmId}
              type={confirmVisible ? 'text' : 'password'}
              required={required}
              autoComplete="new-password"
              value={confirmValue}
              onChange={(e) => onConfirmChange(e.target.value)}
              placeholder="Re-enter password"
              className={`w-full px-3 py-2.5 pr-10 text-xs border rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500 focus:outline-none ${
                confirmMismatch
                  ? 'border-rose-500/80 focus:border-rose-400'
                  : 'border-slate-700 focus:border-cyan-400'
              }`}
            />
            <button
              type="button"
              onClick={() => setConfirmVisible((prev) => !prev)}
              aria-label={confirmVisible ? `Hide ${confirmLabel}` : `Show ${confirmLabel}`}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-100"
            >
              {confirmVisible ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
          {confirmMismatch && (
            <p className="mt-1 text-[11px] text-rose-400">Passwords do not match.</p>
          )}
        </div>
      )}
    </div>
  );
}
