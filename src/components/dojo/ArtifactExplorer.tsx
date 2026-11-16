'use client';

import { useMemo, useState } from 'react';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { artifacts } from '@/lib/registry';
import { ChipFilter } from './badges';
import { renderInline } from './inline';

export function ArtifactExplorer() {
  const [q, setQ] = useState('');
  const [cat, setCat] = useState('all');

  const categories = useMemo(
    () => Array.from(new Set(artifacts.map((a) => a.category))).sort(),
    [],
  );

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return artifacts
      .filter((a) => (cat === 'all' ? true : a.category === cat))
      .filter((a) =>
        query
          ? `${a.name} ${a.path} ${a.desc} ${a.analysis} ${(a.tools ?? []).join(' ')}`
              .toLowerCase()
              .includes(query)
          : true,
      )
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [q, cat]);

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <Input
          placeholder="Поиск: Prefetch, AmCache, USB, shellbags…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="h-10"
          aria-label="Поиск по артефактам"
        />
        <ChipFilter
          options={categories}
          value={cat}
          onChange={setCat}
          allLabel="все категории"
        />
        <p className="text-xs text-muted-foreground">
          Найдено: {filtered.length} из {artifacts.length} артефактов
        </p>
      </div>

      {artifacts.length === 0 ? (
        <p className="text-sm text-muted-foreground">Каталог артефактов наполняется…</p>
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {filtered.map((a) => (
            <div
              key={a.name}
              className="rounded-xl border border-border bg-card p-4 hover:border-primary/40 transition-colors space-y-2.5"
            >
              <div className="flex flex-wrap items-center gap-2">
                <p className="font-semibold text-sm text-primary">{a.name}</p>
                <Badge variant="outline" className="text-[10px]">
                  {a.category}
                </Badge>
              </div>
              <p className="mono-code text-xs text-muted-foreground break-all bg-muted/50 rounded px-2 py-1.5 border border-border/60">
                {a.path}
              </p>
              <p className="text-sm leading-6 text-foreground/85">{renderInline(a.desc)}</p>
              <p className="text-sm leading-6 text-accent-foreground">
                <span className="font-semibold">Разбор: </span>
                {renderInline(a.analysis)}
              </p>
              {a.tools && a.tools.length > 0 ? (
                <div className="flex flex-wrap gap-1.5 pt-0.5">
                  {a.tools.map((t) => (
                    <Badge key={t} variant="secondary" className="text-[10px]">
                      {t}
                    </Badge>
                  ))}
                </div>
              ) : null}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
