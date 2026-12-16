'use client';

import {
  Info,
  AlertTriangle,
  ShieldAlert,
  Lightbulb,
  type LucideIcon,
} from 'lucide-react';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { renderInline } from './inline';
import { PyRunner } from './PyRunner';
import type { Block } from '@/data/types';

function Callout({
  variant,
  title,
  text,
}: {
  variant: 'info' | 'warn' | 'danger' | 'tip';
  title?: string;
  text: string;
}) {
  const conf: Record<string, { icon: LucideIcon; cls: string; label: string }> = {
    info: {
      icon: Info,
      cls: 'border-accent/60 bg-accent/40 text-accent-foreground',
      label: 'Инфо',
    },
    warn: {
      icon: AlertTriangle,
      cls: 'border-amber-500/50 bg-amber-500/10 text-amber-200',
      label: 'Внимание',
    },
    danger: {
      icon: ShieldAlert,
      cls: 'border-destructive/50 bg-destructive/10 text-red-200',
      label: 'Опасность',
    },
    tip: {
      icon: Lightbulb,
      cls: 'border-emerald-500/50 bg-emerald-500/10 text-emerald-200',
      label: 'Совет',
    },
  };
  const c = conf[variant];
  const Icon = c.icon;
  return (
    <div className={`rounded-lg border px-4 py-3 my-4 ${c.cls}`}>
      <div className="flex items-start gap-3">
        <Icon className="h-4 w-4 mt-1 shrink-0" aria-hidden />
        <div className="text-sm leading-relaxed">
          {title ? <p className="font-semibold mb-1">{title}</p> : null}
          <p>{renderInline(text)}</p>
        </div>
      </div>
    </div>
  );
}

export function ChapterBody({ blocks }: { blocks: Block[] }) {
  return (
    <div className="space-y-4">
      {blocks.map((b, i) => {
        switch (b.type) {
          case 'p':
            return (
              <p key={i} className="text-[15px] leading-7 text-foreground/90">
                {renderInline(b.text)}
              </p>
            );
          case 'sub':
            return (
              <h4
                key={i}
                className="text-base font-semibold pt-2 flex items-center gap-2 text-foreground"
              >
                <span className="inline-block h-4 w-1 rounded bg-primary" aria-hidden />
                {renderInline(b.text)}
              </h4>
            );
          case 'list':
            return b.ordered ? (
              <ol
                key={i}
                className="list-decimal ml-6 space-y-1.5 text-[15px] leading-7 text-foreground/90"
              >
                {b.items.map((it, j) => (
                  <li key={j}>{renderInline(it)}</li>
                ))}
              </ol>
            ) : (
              <ul key={i} className="space-y-1.5 text-[15px] leading-7 text-foreground/90">
                {b.items.map((it, j) => (
                  <li key={j} className="flex gap-2.5">
                    <span className="mt-2.5 h-1.5 w-1.5 shrink-0 rounded-full bg-primary" aria-hidden />
                    <span>{renderInline(it)}</span>
                  </li>
                ))}
              </ul>
            );
          case 'table':
            return (
              <div
                key={i}
                className="rounded-lg border border-border overflow-hidden max-w-full"
              >
                <Table>
                  <TableHeader>
                    <TableRow className="bg-muted/60 hover:bg-muted/60">
                      {b.head.map((h, j) => (
                        <TableHead key={j} className="text-xs font-semibold">
                          {renderInline(h)}
                        </TableHead>
                      ))}
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {b.rows.map((r, j) => (
                      <TableRow key={j}>
                        {r.map((c, k) => (
                          <TableCell key={k} className="text-sm align-top">
                            {renderInline(c)}
                          </TableCell>
                        ))}
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            );
          case 'code':
            return (
              <div
                key={i}
                className="rounded-lg border border-border overflow-hidden bg-[oklch(0.13_0.008_160)]"
              >
                {b.title ? (
                  <div className="px-4 py-2 text-xs font-medium text-muted-foreground border-b border-border/60 bg-muted/30 flex items-center gap-2">
                    <span className="h-2 w-2 rounded-full bg-primary/70" aria-hidden />
                    {b.title}
                  </div>
                ) : null}
                <pre className="mono-code text-[13px] leading-6 overflow-x-auto p-4 text-emerald-100/90 whitespace-pre">
                  {b.code}
                </pre>
                {b.runnable ? (
                  <div className="px-4 pb-3">
                    <PyRunner code={b.code} />
                  </div>
                ) : null}
              </div>
            );
          case 'callout':
            return <Callout key={i} variant={b.variant} title={b.title} text={b.text} />;
          case 'image':
            return (
              <figure key={i} className="my-4">
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src={b.src}
                  alt={b.caption ?? 'иллюстрация'}
                  className="rounded-lg border border-border w-full"
                  loading="lazy"
                />
                {b.caption ? (
                  <figcaption className="text-xs text-muted-foreground mt-1.5 text-center">
                    {renderInline(b.caption)}
                  </figcaption>
                ) : null}
              </figure>
            );
          case 'cards':
            return (
              <div key={i} className="grid gap-3 sm:grid-cols-2">
                {b.items.map((c, j) => (
                  <div
                    key={j}
                    className="rounded-lg border border-border bg-card p-4 hover:border-primary/40 transition-colors"
                  >
                    <p className="font-semibold text-sm mb-1.5 text-primary">
                      {renderInline(c.title)}
                    </p>
                    <p className="text-sm leading-6 text-foreground/80">
                      {renderInline(c.text)}
                    </p>
                  </div>
                ))}
              </div>
            );
          default:
            return null;
        }
      })}
    </div>
  );
}
