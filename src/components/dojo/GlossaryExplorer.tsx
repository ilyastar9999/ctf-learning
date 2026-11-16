'use client';

import { useMemo, useState } from 'react';
import { Input } from '@/components/ui/input';
import { glossary, glossaryGroups } from '@/lib/registry';
import { ChipFilter } from './badges';

export function GlossaryExplorer() {
  const [q, setQ] = useState('');
  const [group, setGroup] = useState('all');

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return glossary
      .filter((g) => (group === 'all' ? true : g.group === group))
      .filter((g) =>
        query ? `${g.term} ${g.def}`.toLowerCase().includes(query) : true,
      )
      .sort((a, b) => a.term.localeCompare(b.term));
  }, [q, group]);

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <Input
          placeholder="Поиск: PAC, SID, hive, syscall…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="h-10"
          aria-label="Поиск по глоссарию"
        />
        <ChipFilter
          options={glossaryGroups}
          value={group}
          onChange={setGroup}
          allLabel="все группы"
        />
        <p className="text-xs text-muted-foreground">
          Найдено: {filtered.length} из {glossary.length} терминов
        </p>
      </div>

      {glossary.length === 0 ? (
        <p className="text-sm text-muted-foreground">Глоссарий наполняется…</p>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {filtered.map((g) => (
            <div
              key={g.term}
              className="rounded-xl border border-border bg-card p-4 hover:border-primary/40 transition-colors"
            >
              <p className="mono-code text-sm font-semibold text-primary">{g.term}</p>
              <p className="text-sm text-foreground/85 leading-6 mt-1.5">{g.def}</p>
              <p className="text-[10px] text-muted-foreground mt-2">{g.group}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
