import { AlertTriangle, CheckCircle2, Clock, ShieldOff, XCircle } from 'lucide-react';

interface StatusLabelProps {
  value: string;
}

/**
 * Clean semantic status readout pairing explicit icon + text label for midnight ops UI.
 */
export function StatusLabel({ value }: StatusLabelProps) {
  const upper = value.toUpperCase();

  if (
    upper === 'ACTIVE' ||
    upper === 'ALLOW' ||
    upper === 'ALLOWED' ||
    upper === 'EXECUTED' ||
    upper === 'SUCCEEDED' ||
    upper === 'COMMITTED' ||
    upper === 'PASS' ||
    upper === 'VERIFIED' ||
    upper === 'CONNECTED_VERIFIED'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{upper}</span>
      </span>
    );
  }

  if (
    upper === 'APPROVAL_REQUIRED' ||
    upper === 'PENDING' ||
    upper === 'SUSPENDED' ||
    upper === 'PARTIALLY_COMPLETED' ||
    upper === 'APPROVED' ||
    upper === 'MEDIUM' ||
    upper === 'AWAITING_SERVER_CREDENTIALS' ||
    upper === 'REQUIRES_CREDENTIALS' ||
    upper === 'REQUIRES_PROVIDER_CONFIG' ||
    upper === 'NEEDS SETUP' ||
    upper === 'SEEDED' ||
    upper === 'SEEDED_FIXTURE'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
        <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{upper}</span>
      </span>
    );
  }

  if (upper === 'REVOKED') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400 whitespace-nowrap">
        <ShieldOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{upper}</span>
      </span>
    );
  }

  if (
    upper === 'BLOCKED' ||
    upper === 'DENY' ||
    upper === 'REJECTED' ||
    upper === 'FAILED' ||
    upper === 'EXPIRED' ||
    upper === 'HIGH' ||
    upper === 'CRITICAL' ||
    upper === 'BROKEN' ||
    upper === 'CONNECTION_ERROR'
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-400 whitespace-nowrap">
        <XCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{upper}</span>
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300 whitespace-nowrap">
      <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{upper}</span>
    </span>
  );
}
