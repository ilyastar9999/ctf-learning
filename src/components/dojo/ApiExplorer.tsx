'use client';

import { useMemo, useState } from 'react';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { apis, apiGroups } from '@/lib/registry';
import { ChipFilter } from './badges';
import { renderInline } from './inline';

export function ApiExplorer() {
  const [q, setQ] = useState('');
  const [group, setGroup] = useState('all');

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return apis
      .filter((a) => (group === 'all' ? true : a.group === group))
      .filter((a) =>
        query
          ? `${a.name} ${a.dll} ${a.purpose} ${a.native ?? ''} ${a.abuse ?? ''}`
              .toLowerCase()
              .includes(query)
          : true,
      )
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [q, group]);

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <Input
          placeholder="Поиск: CreateProcess, inject, token, VirtualAlloc…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="h-10"
          aria-label="Поиск по API"
        />
        <ChipFilter options={apiGroups} value={group} onChange={setGroup} allLabel="все группы" />
        <p className="text-xs text-muted-foreground">
          Найдено: {filtered.length} из {apis.length} карточек
        </p>
      </div>

      {apis.length === 0 ? (
        <p className="text-sm text-muted-foreground">Каталог API наполняется…</p>
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((a) => (
            <div
              key={a.name}
              className="rounded-xl border border-border bg-card p-4 hover:border-primary/40 transition-colors flex flex-col gap-2"
            >
              <div className="flex items-start justify-between gap-2">
                <p className="mono-code text-sm font-semibold text-primary break-all">{a.name}</p>
                <Badge variant="secondary" className="text-[10px] shrink-0">
                  {a.dll}
                </Badge>
              </div>
              <p className="text-sm text-foreground/85 leading-6">{renderInline(a.purpose)}</p>
              {a.native ? (
                <p className="text-xs text-muted-foreground leading-5">
                  <span className="font-semibold">Native: </span>
                  <span className="mono-code">{a.native}</span>
                </p>
              ) : null}
              {a.abuse ? (
                <p className="text-xs rounded-lg border border-amber-500/40 bg-amber-500/10 text-amber-200 px-2.5 py-1.5 leading-5">
                  <span className="font-semibold">Абьюз: </span>
                  {renderInline(a.abuse)}
                </p>
              ) : null}
              <div className="mt-auto pt-1">
                <Badge variant="outline" className="text-[10px] text-muted-foreground">
                  {a.group}
                </Badge>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
