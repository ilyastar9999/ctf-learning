'use client';

import { useMemo, useState } from 'react';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { structures } from '@/lib/registry';
import { ChipFilter } from './badges';
import { renderInline } from './inline';

export function StructExplorer() {
  const [q, setQ] = useState('');
  const [kind, setKind] = useState('all');

  const kinds = useMemo(
    () => Array.from(new Set(structures.map((s) => s.kind))).sort(),
    [],
  );

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return structures
      .filter((s) => (kind === 'all' ? true : s.kind === kind))
      .filter((s) =>
        query
          ? `${s.name} ${s.desc} ${s.relevance ?? ''}`.toLowerCase().includes(query)
          : true,
      )
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [q, kind]);

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <Input
          placeholder="Поиск: EPROCESS, PEB, Token, VAD…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="h-10"
          aria-label="Поиск по структурам"
        />
        <ChipFilter options={kinds} value={kind} onChange={setKind} allLabel="все типы" />
        <p className="text-xs text-muted-foreground">
          Найдено: {filtered.length} из {structures.length} структур
        </p>
      </div>

      {structures.length === 0 ? (
        <p className="text-sm text-muted-foreground">Каталог структур наполняется…</p>
      ) : (
        <div className="space-y-4">
          {filtered.map((s) => (
            <div
              key={s.name}
              className="rounded-xl border border-border bg-card overflow-hidden"
            >
              <div className="px-4 md:px-5 py-3.5 bg-muted/40 flex flex-wrap items-center gap-2.5">
                <p className="mono-code text-sm font-bold text-primary">{s.name}</p>
                <span className="text-xs text-muted-foreground">{s.kind}</span>
              </div>
              <div className="px-4 md:px-5 py-4 space-y-3">
                <p className="text-sm leading-6 text-foreground/90">{renderInline(s.desc)}</p>
                {s.fields && s.fields.length > 0 ? (
                  <div className="rounded-lg border border-border overflow-hidden">
                    <Table>
                      <TableHeader>
                        <TableRow className="bg-muted/60 hover:bg-muted/60">
                          <TableHead className="text-xs w-[220px]">Поле</TableHead>
                          <TableHead className="text-xs">Значение для DFIR / RE</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {s.fields.map((f) => (
                          <TableRow key={f.name}>
                            <TableCell className="mono-code text-xs text-primary align-top">
                              {f.name}
                            </TableCell>
                            <TableCell className="text-sm">{renderInline(f.desc)}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                ) : null}
                {s.relevance ? (
                  <p className="text-sm rounded-lg border border-accent/60 bg-accent/40 text-accent-foreground px-3 py-2 leading-6">
                    <span className="font-semibold">Зачем это знать: </span>
                    {renderInline(s.relevance)}
                  </p>
                ) : null}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
