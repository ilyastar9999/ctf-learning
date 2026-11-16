'use client';

import { useMemo, useState } from 'react';
import { Input } from '@/components/ui/input';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Badge } from '@/components/ui/badge';
import { events, eventChannels } from '@/lib/registry';
import { ChipFilter, SeverityBadge } from './badges';

export function EventExplorer({ focusEventId }: { focusEventId?: number }) {
  const [q, setQ] = useState('');
  const [channel, setChannel] = useState('all');
  const [sev, setSev] = useState('all');
  const [selected, setSelected] = useState<(typeof events)[number] | null>(
    focusEventId ? (events.find((ev) => ev.id === focusEventId) ?? null) : null,
  );

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return events
      .filter((e) => (channel === 'all' ? true : e.channel === channel))
      .filter((e) => (sev === 'all' ? true : e.severity === sev))
      .filter((e) =>
        query
          ? `${e.id} ${e.name} ${e.meaning} ${e.attack ?? ''} ${e.detection ?? ''} ${(e.mitre ?? []).join(' ')}`
              .toLowerCase()
              .includes(query)
          : true,
      )
      .sort((a, b) => a.id - b.id);
  }, [q, channel, sev]);

  return (
    <div className="space-y-4">
      <div className="space-y-3">
        <Input
          placeholder="Поиск: 4688, Kerberos, инъекция, T1055…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          className="h-10"
          aria-label="Поиск по событиям"
        />
        <div className="space-y-2">
          <ChipFilter options={eventChannels} value={channel} onChange={setChannel} allLabel="все каналы" />
          <ChipFilter
            options={['low', 'medium', 'high', 'critical']}
            value={sev}
            onChange={setSev}
            allLabel="любая значимость"
          />
        </div>
        <p className="text-xs text-muted-foreground">
          Найдено: {filtered.length} из {events.length} событий
        </p>
      </div>

      {events.length === 0 ? (
        <p className="text-sm text-muted-foreground">База событий наполняется…</p>
      ) : (
        <div className="rounded-xl border border-border overflow-hidden">
          <div className="max-h-[640px] overflow-y-auto">
            <table className="w-full text-sm">
              <thead className="sticky top-0 bg-muted/95 backdrop-blur z-10">
                <tr className="text-left">
                  <th className="px-3 py-2.5 font-semibold text-xs w-[70px]">ID</th>
                  <th className="px-3 py-2.5 font-semibold text-xs w-[150px]">Канал</th>
                  <th className="px-3 py-2.5 font-semibold text-xs">Название</th>
                  <th className="px-3 py-2.5 font-semibold text-xs w-[110px] text-right pr-4">
                    Значимость
                  </th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((e, i) => (
                  <tr
                    key={`${e.channel}-${e.id}-${i}`}
                    className="border-t border-border/60 hover:bg-muted/60 cursor-pointer transition-colors"
                    onClick={() => setSelected(e)}
                  >
                    <td className="px-3 py-2.5 mono-code text-primary font-medium">{e.id}</td>
                    <td className="px-3 py-2.5 text-xs text-muted-foreground">{e.channel}</td>
                    <td className="px-3 py-2.5">{e.name}</td>
                    <td className="px-3 py-2.5 text-right pr-4">
                      <SeverityBadge sev={e.severity} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <Dialog open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
        <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
          {selected ? (
            <>
              <DialogHeader>
                <DialogTitle className="flex flex-wrap items-center gap-2">
                  <span className="mono-code text-primary">{selected.id}</span>
                  <span>{selected.name}</span>
                </DialogTitle>
                <DialogDescription className="flex flex-wrap items-center gap-2">
                  <Badge variant="secondary">{selected.channel}</Badge>
                  <SeverityBadge sev={selected.severity} />
                  {(selected.mitre ?? []).map((m) => (
                    <Badge key={m} variant="outline" className="mono-code text-[10px]">
                      {m}
                    </Badge>
                  ))}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4 text-sm leading-6">
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-1">
                    Что означает
                  </p>
                  <p className="text-foreground/90">{selected.meaning}</p>
                </div>
                {selected.attack ? (
                  <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2.5">
                    <p className="text-xs font-semibold uppercase tracking-wide text-red-300 mb-1">
                      Как злоупотребляют
                    </p>
                    <p className="text-foreground/90">{selected.attack}</p>
                  </div>
                ) : null}
                {selected.detection ? (
                  <div className="rounded-lg border border-primary/40 bg-primary/10 px-3 py-2.5">
                    <p className="text-xs font-semibold uppercase tracking-wide text-primary mb-1">
                      Детект / чек-лист
                    </p>
                    <p className="text-foreground/90">{selected.detection}</p>
                  </div>
                ) : null}
              </div>
            </>
          ) : null}
        </DialogContent>
      </Dialog>
    </div>
  );
}
