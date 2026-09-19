import { cn } from '@/lib/utils';
import { RiskBand } from '@/lib/types';

interface RiskBadgeProps {
  score: number;
  band: RiskBand | string;
  size?: 'sm' | 'md' | 'lg';
  showScore?: boolean;
}

const bandConfig: Record<string, { color: string; bg: string; border: string; label: string }> = {
  low: {
    color: 'text-success',
    bg: 'bg-success/10',
    border: 'border-success/30',
    label: 'LOW',
  },
  moderate: {
    color: 'text-warning',
    bg: 'bg-warning/10',
    border: 'border-warning/30',
    label: 'MODERATE',
  },
  high: {
    color: 'text-orange-400',
    bg: 'bg-orange-500/10',
    border: 'border-orange-500/30',
    label: 'HIGH',
  },
  critical: {
    color: 'text-destructive',
    bg: 'bg-destructive/10',
    border: 'border-destructive/30',
    label: 'CRITICAL',
  },
};

export function RiskBadge({ score, band, size = 'md', showScore = true }: RiskBadgeProps) {
  const config = bandConfig[band] || bandConfig.low;

  const sizeClasses = {
    sm: 'px-2 py-0.5 text-[10px] gap-1',
    md: 'px-2.5 py-1 text-xs gap-1.5',
    lg: 'px-3.5 py-1.5 text-sm gap-2',
  };

  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full border font-semibold uppercase tracking-wide',
        config.color,
        config.bg,
        config.border,
        sizeClasses[size],
      )}
    >
      {showScore && <span className="tabular-nums">{score}</span>}
      <span>{config.label}</span>
    </span>
  );
}
