'use client';

import { Badge } from '@/components/ui/badge';

const SEV: Record<string, { label: string; cls: string }> = {
  low: { label: 'низкий', cls: 'text-muted-foreground border-border' },
  medium: { label: 'средний', cls: 'text-amber-300 border-amber-500/40 bg-amber-500/10' },
  high: { label: 'высокий', cls: 'text-orange-300 border-orange-500/40 bg-orange-500/10' },
  critical: { label: 'критичный', cls: 'text-red-300 border-red-500/50 bg-red-500/10' },
};

export function SeverityBadge({ sev }: { sev: string }) {
  const c = SEV[sev] ?? SEV.low;
  return (
    <Badge variant="outline" className={`text-[10px] whitespace-nowrap ${c.cls}`}>
      {c.label}
    </Badge>
  );
}

export function ChipFilter({
  options,
  value,
  onChange,
  allLabel,
}: {
  options: string[];
  value: string;
  onChange: (v: string) => void;
  allLabel?: string;
}) {
  return (
    <div className="flex flex-wrap gap-1.5">
      <button
        onClick={() => onChange('all')}
        className={`rounded-full border px-2.5 py-1 text-xs transition-colors ${
          value === 'all'
            ? 'border-primary/60 bg-primary/15 text-primary font-medium'
            : 'border-border text-muted-foreground hover:bg-muted'
        }`}
      >
        {allLabel ?? 'все'}
      </button>
      {options.map((o) => (
        <button
          key={o}
          onClick={() => onChange(value === o ? 'all' : o)}
          className={`rounded-full border px-2.5 py-1 text-xs transition-colors ${
            value === o
              ? 'border-primary/60 bg-primary/15 text-primary font-medium'
              : 'border-border text-muted-foreground hover:bg-muted'
          }`}
        >
          {o}
        </button>
      ))}
    </div>
  );
}
