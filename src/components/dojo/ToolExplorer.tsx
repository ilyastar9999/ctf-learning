'use client';

import { useMemo, useState } from 'react';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { tools, toolCategories } from '@/lib/registry';
import { ChipFilter } from './badges';

const LICENSE_RU: Record<string, string> = {
  free: 'бесплатно',
  paid: 'платно',
  freemium: 'freemium',
};

export function ToolExplorer() {
  const [q, setQ] = useState('');
  const [cat, setCat] = useState('all');

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return tools
      .filter((t) => (cat === 'all' ? true : t.category === cat))
      .filter((t) =>
        query
          ? `${t.name} ${t.desc} ${t.use} ${t.category}`.toLowerCase().includes(query)
          : true,
      )
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [q, cat]);

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <Input
          placeholder="Поиск: Volatility, x64dbg, KAPE, BloodHound…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="h-10"
          aria-label="Поиск по инструментам"
        />
        <ChipFilter
          options={toolCategories}
          value={cat}
          onChange={setCat}
          allLabel="все категории"
        />
        <p className="text-xs text-muted-foreground">
          Найдено: {filtered.length} из {tools.length} инструментов
        </p>
      </div>

      {tools.length === 0 ? (
        <p className="text-sm text-muted-foreground">Каталог инструментов наполняется…</p>
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((t) => (
            <div
              key={t.name}
              className="rounded-xl border border-border bg-card p-4 hover:border-primary/40 transition-colors space-y-2"
            >
              <div className="flex flex-wrap items-center gap-2">
                <p className="mono-code text-sm font-semibold text-primary">{t.name}</p>
                <Badge
                  variant="outline"
                  className={`text-[10px] ${
                    t.license === 'free'
                      ? 'text-emerald-300 border-emerald-500/40'
                      : t.license === 'paid'
                        ? 'text-amber-300 border-amber-500/40'
                        : 'text-muted-foreground'
                  }`}
                >
                  {LICENSE_RU[t.license] ?? t.license}
                </Badge>
                <Badge variant="secondary" className="text-[10px] ml-auto">
                  {t.category}
                </Badge>
              </div>
              <p className="text-sm text-foreground/85 leading-6">{t.desc}</p>
              <p className="text-xs text-muted-foreground leading-5">
                <span className="font-semibold text-foreground/70">Когда брать: </span>
                {t.use}
              </p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
