'use client';

import { useMemo, useState } from 'react';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { adtechniques, adPhases } from '@/lib/registry';
import { ChipFilter } from './badges';
import { renderInline } from './inline';

const PHASE_RU: Record<string, string> = {
  recon: 'разведка',
  creds: 'креды',
  lateral: 'латеральное',
  domain: 'захват домена',
  persistence: 'персистентность',
  abuse: 'абьюз',
};

export function AdMatrixExplorer() {
  const [q, setQ] = useState('');
  const [phase, setPhase] = useState('all');

  const phases = useMemo(() => adPhases.filter(Boolean).sort(), []);

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return adtechniques
      .filter((t) => (phase === 'all' ? true : t.phase === phase))
      .filter((t) =>
        query
          ? `${t.name} ${t.mitre} ${t.desc} ${t.detection} ${t.events.map((e) => e.id).join(' ')}`
              .toLowerCase()
              .includes(query)
          : true,
      )
      .sort((a, b) => a.mitre.localeCompare(b.mitre));
  }, [q, phase]);

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <Input
          placeholder="Поиск: DCSync, 4769, golden ticket, T1558…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="h-10"
          aria-label="Поиск по AD-техникам"
        />
        <ChipFilter
          options={phases}
          value={phase}
          onChange={setPhase}
          allLabel="все фазы"
        />
        <p className="text-xs text-muted-foreground">
          Найдено: {filtered.length} из {adtechniques.length} техник
        </p>
      </div>

      {adtechniques.length === 0 ? (
        <p className="text-sm text-muted-foreground">AD-матрица наполняется…</p>
      ) : (
        <div className="space-y-4">
          {filtered.map((t) => (
            <div
              key={t.name}
              className="rounded-xl border border-border bg-card overflow-hidden"
            >
              <div className="px-4 md:px-5 py-3.5 bg-muted/40 flex flex-wrap items-center gap-2.5">
                <p className="font-semibold text-sm text-primary">{t.name}</p>
                <Badge variant="outline" className="mono-code text-[10px]">
                  {t.mitre}
                </Badge>
                <Badge variant="secondary" className="text-[10px]">
                  {PHASE_RU[t.phase] ?? t.phase}
                </Badge>
              </div>
              <div className="px-4 md:px-5 py-4 space-y-3">
                <p className="text-sm leading-6 text-foreground/90">{renderInline(t.desc)}</p>
                {t.events.length > 0 ? (
                  <div className="rounded-lg border border-border overflow-hidden">
                    <Table>
                      <TableHeader>
                        <TableRow className="bg-muted/60 hover:bg-muted/60">
                          <TableHead className="text-xs w-[90px]">ID</TableHead>
                          <TableHead className="text-xs w-[150px]">Канал</TableHead>
                          <TableHead className="text-xs">Что смотреть</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {t.events.map((e, i) => (
                          <TableRow key={`${e.id}-${i}`}>
                            <TableCell className="mono-code text-xs text-primary">
                              {e.id}
                            </TableCell>
                            <TableCell className="text-xs text-muted-foreground">
                              {e.channel}
                            </TableCell>
                            <TableCell className="text-sm">{e.note}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                ) : null}
                <p className="text-sm rounded-lg border border-primary/40 bg-primary/10 px-3 py-2 leading-6 text-accent-foreground">
                  <span className="font-semibold">Детект: </span>
                  {renderInline(t.detection)}
                </p>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
