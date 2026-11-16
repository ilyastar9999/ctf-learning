'use client';

import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { EventExplorer } from './EventExplorer';
import { ApiExplorer } from './ApiExplorer';
import { StructExplorer } from './StructExplorer';
import { ArtifactExplorer } from './ArtifactExplorer';
import { AdMatrixExplorer } from './AdMatrixExplorer';
import { ToolExplorer } from './ToolExplorer';
import { GlossaryExplorer } from './GlossaryExplorer';
import type { ExplorerTab, View } from '@/lib/views';

const TABS: { value: ExplorerTab; label: string }[] = [
  { value: 'events', label: 'События' },
  { value: 'apis', label: 'WinAPI' },
  { value: 'structures', label: 'Структуры' },
  { value: 'artifacts', label: 'Артефакты' },
  { value: 'ad', label: 'AD-матрица' },
  { value: 'tools', label: 'Инструменты' },
  { value: 'glossary', label: 'Глоссарий' },
];

export function ExplorerView({
  tab,
  focusEventId,
  onNavigate,
}: {
  tab: ExplorerTab;
  focusEventId?: number;
  onNavigate: (v: View) => void;
}) {
  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl md:text-3xl font-extrabold">База данных додзё</h1>
        <p className="mt-2 text-[15px] text-muted-foreground max-w-3xl leading-7">
          Справочники для ежедневной работы: журналы событий с детектом, WinAPI/NT API,
          структуры ядра, форензик-артефакты, матрица AD-атак, инструменты и глоссарий.
          Быстрый доступ — <span className="mono-code text-primary">Ctrl+K</span>.
        </p>
      </header>

      <Tabs value={tab} onValueChange={() => undefined} key={tab}>
        <TabsList className="flex flex-wrap h-auto gap-1 w-full bg-muted/60 p-1">
          {TABS.map((t) => (
            <TabsTrigger
              key={t.value}
              value={t.value}
              className="text-xs sm:text-sm"
              onClick={() => onNavigate({ kind: 'explorer', tab: t.value })}
            >
              {t.label}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>

      {tab === 'events' && (
        <EventExplorer key={focusEventId ?? 'none'} focusEventId={focusEventId} />
      )}
      {tab === 'apis' && <ApiExplorer />}
      {tab === 'structures' && <StructExplorer />}
      {tab === 'artifacts' && <ArtifactExplorer />}
      {tab === 'ad' && <AdMatrixExplorer />}
      {tab === 'tools' && <ToolExplorer />}
      {tab === 'glossary' && <GlossaryExplorer />}
    </div>
  );
}
