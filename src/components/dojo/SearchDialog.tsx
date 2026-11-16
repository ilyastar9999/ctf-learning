'use client';

import { useEffect, useMemo, useState } from 'react';
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from '@/components/ui/command';
import {
  events,
  apis,
  structures,
  artifacts,
  adtechniques,
  tools,
  glossary,
  modules,
  tasks,
  flashcards,
} from '@/lib/registry';
import { ModuleIcon } from './ModuleIcon';
import type { View } from '@/lib/views';

const limit = (arr: unknown[], n = 7) => arr.slice(0, n) as any[];

export function SearchDialog({
  open,
  onOpenChange,
  onNavigate,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  onNavigate: (v: View) => void;
}) {
  // Локальная фильтрация: cmdk получает только совпавшие элементы (shouldFilter=false),
  // поэтому render-limits не отрезают новые записи до поиска.
  const [q, setQ] = useState('');

  const handleOpenChange = (v: boolean) => {
    if (!v) setQ('');
    onOpenChange(v);
  };

  useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if ((e.key === 'k' || e.key === 'K') && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    document.addEventListener('keydown', down);
    return () => document.removeEventListener('keydown', down);
  }, [open, onOpenChange]);

  const run = (v: View) => {
    onOpenChange(false);
    onNavigate(v);
  };

  const needle = q.trim().toLowerCase();
  const matches = (...parts: string[]) =>
    needle === '' || parts.join(' ').toLowerCase().includes(needle);

  const chapterItems = useMemo(
    () =>
      modules.flatMap((m) =>
        m.chapters.map((ch) => ({
          ch,
          m,
          kw: `${m.title} ${ch.title} ${ch.summary} ${ch.blocks
            .flatMap((b) => ('text' in b ? [b.text] : []))
            .join(' ')
            .slice(0, 400)
            .toLowerCase()}`,
        })),
      ),
    [],
  );

  return (
    <CommandDialog
      open={open}
      onOpenChange={handleOpenChange}
      command={{ shouldFilter: false }}
    >
      <CommandInput
        value={q}
        onValueChange={setQ}
        placeholder="Поиск: событие 4688, EPROCESS, Kerberoasting, Volatility, fls, evtx…"
      />
      <CommandList className="max-h-[420px]">
        <CommandEmpty>Ничего не найдено. Попробуй иначе — например «4624» или «PEB».</CommandEmpty>

        <CommandGroup heading="Модули">
          {limit(
            modules
              .filter((m) =>
                matches(m.title, m.tagline),
              )
              .map((m) => ({ m })),
            12,
          ).map(({ m }) => (
            <CommandItem
              key={m.id}
              onSelect={() => run({ kind: 'module', moduleId: m.id })}
            >
              <ModuleIcon name={m.icon} className="h-4 w-4 text-primary" />
              <span>{m.title}</span>
            </CommandItem>
          ))}
        </CommandGroup>

        <CommandGroup heading="Главы">
          {limit(
            chapterItems.filter(({ ch, m }) => matches(m.title, ch.title, ch.summary)),
            12,
          ).map(({ ch, m }) => (
            <CommandItem
              key={ch.id}
              onSelect={() =>
                run({ kind: 'module', moduleId: m.id, chapterId: ch.id })
              }
            >
              <ModuleIcon name={m.icon} className="h-3.5 w-3.5 text-muted-foreground" />
              <span>{ch.title}</span>
              <span className="ml-auto text-[10px] text-muted-foreground truncate max-w-[140px]">
                {m.title}
              </span>
            </CommandItem>
          ))}
        </CommandGroup>

        {events.length > 0 && (
          <CommandGroup heading="События">
            {limit(
              events
                .filter((e) => matches(`${e.id} ${e.channel} ${e.name} ${e.meaning}`))
                .map((e) => ({ e })),
            ).map(({ e }) => (
              <CommandItem
                key={`${e.channel}-${e.id}`}
                onSelect={() => run({ kind: 'explorer', tab: 'events', focusEventId: e.id })}
              >
                <span className="mono-code text-xs text-primary w-12">{e.id}</span>
                <span className="truncate">{e.name}</span>
                <span className="ml-auto text-[10px] text-muted-foreground">{e.channel}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}

        {apis.length > 0 && (
          <CommandGroup heading="WinAPI">
            {limit(
              apis
                .filter((a) => matches(a.name, a.dll, a.purpose))
                .map((a) => ({ a })),
            ).map(({ a }) => (
              <CommandItem
                key={a.name}
                onSelect={() => run({ kind: 'explorer', tab: 'apis' })}
              >
                <span className="mono-code text-xs text-primary">{a.name}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}

        {structures.length > 0 && (
          <CommandGroup heading="Структуры">
            {limit(
              structures
                .filter((s) => matches(s.name, s.desc))
                .map((s) => ({ s })),
            ).map(({ s }) => (
              <CommandItem
                key={s.name}
                onSelect={() => run({ kind: 'explorer', tab: 'structures' })}
              >
                <span className="mono-code text-xs text-primary">{s.name}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}

        {artifacts.length > 0 && (
          <CommandGroup heading="Артефакты">
            {limit(
              artifacts
                .filter((a) => matches(a.name, a.path, a.desc))
                .map((a) => ({ a })),
            ).map(({ a }) => (
              <CommandItem
                key={a.name}
                onSelect={() => run({ kind: 'explorer', tab: 'artifacts' })}
              >
                <span className="text-sm">{a.name}</span>
                <span className="ml-auto text-[10px] text-muted-foreground">{a.category}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}

        {adtechniques.length > 0 && (
          <CommandGroup heading="AD-техники">
            {limit(
              adtechniques
                .filter((t) => matches(t.name, t.mitre, t.desc))
                .map((t) => ({ t })),
            ).map(({ t }) => (
              <CommandItem
                key={t.name}
                onSelect={() => run({ kind: 'explorer', tab: 'ad' })}
              >
                <span className="text-sm">{t.name}</span>
                <span className="mono-code ml-auto text-[10px] text-muted-foreground">
                  {t.mitre}
                </span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}

        {tools.length > 0 && (
          <CommandGroup heading="Инструменты">
            {limit(
              tools
                .filter((t) => matches(t.name, t.desc, t.use))
                .map((t) => ({ t })),
            ).map(({ t }) => (
              <CommandItem
                key={t.name}
                onSelect={() => run({ kind: 'explorer', tab: 'tools' })}
              >
                <span className="text-sm">{t.name}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}

        {glossary.length > 0 && (
          <CommandGroup heading="Глоссарий">
            {limit(
              glossary
                .filter((g) => matches(g.term, g.def))
                .map((g) => ({ g })),
            ).map(({ g }) => (
              <CommandItem
                key={g.term}
                onSelect={() => run({ kind: 'explorer', tab: 'glossary' })}
              >
                <span className="text-sm">{g.term}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}

        {tasks.length > 0 && (
          <CommandGroup heading="Задания">
            {limit(
              tasks
                .filter((t) => matches(t.title, t.brief))
                .map((t) => ({ t })),
            ).map(({ t }) => (
              <CommandItem
                key={t.id}
                onSelect={() => run({ kind: 'training', tab: 'tasks' })}
              >
                <span className="text-sm">{t.title}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}

        {flashcards.length > 0 && (
          <CommandGroup heading="Флеш-карты">
            {limit(
              flashcards
                .filter((f) => matches(f.term, f.def))
                .map((f, i) => ({ f, i })),
            ).map(({ f, i }) => (
              <CommandItem
                key={`fc-${i}`}
                onSelect={() => run({ kind: 'training', tab: 'flashcards' })}
              >
                <span className="text-sm">{f.term}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}
      </CommandList>
    </CommandDialog>
  );
}
