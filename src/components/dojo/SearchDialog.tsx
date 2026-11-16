'use client';

import { useEffect } from 'react';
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

  return (
    <CommandDialog open={open} onOpenChange={onOpenChange}>
      <CommandInput placeholder="Поиск: событие 4688, EPROCESS, Kerberoasting, Volatility…" />
      <CommandList className="max-h-[420px]">
        <CommandEmpty>Ничего не найдено. Попробуй иначе — например «4624» или «PEB».</CommandEmpty>

        <CommandGroup heading="Модули">
          {limit(
            modules.filter((m) => m.chapters.length > 0 || true).map((m) => ({
              m,
              kw: (m.title + ' ' + m.tagline).toLowerCase(),
            })),
            12,
          ).map(({ m, kw }) => (
            <CommandItem
              key={m.id}
              keywords={[kw]}
              onSelect={() => run({ kind: 'module', moduleId: m.id })}
            >
              <ModuleIcon name={m.icon} className="h-4 w-4 text-primary" />
              <span>{m.title}</span>
            </CommandItem>
          ))}
        </CommandGroup>

        {events.length > 0 && (
          <CommandGroup heading="События">
            {limit(
              events.map((e) => ({
                e,
                kw: `${e.id} ${e.channel} ${e.name} ${e.meaning}`.toLowerCase(),
              })),
            ).map(({ e, kw }) => (
              <CommandItem
                key={`${e.channel}-${e.id}`}
                keywords={[kw]}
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
              apis.map((a) => ({
                a,
                kw: `${a.name} ${a.dll} ${a.purpose}`.toLowerCase(),
              })),
            ).map(({ a, kw }) => (
              <CommandItem
                key={a.name}
                keywords={[kw]}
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
              structures.map((s) => ({
                s,
                kw: `${s.name} ${s.desc}`.toLowerCase(),
              })),
            ).map(({ s, kw }) => (
              <CommandItem
                key={s.name}
                keywords={[kw]}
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
              artifacts.map((a) => ({
                a,
                kw: `${a.name} ${a.path} ${a.desc}`.toLowerCase(),
              })),
            ).map(({ a, kw }) => (
              <CommandItem
                key={a.name}
                keywords={[kw]}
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
              adtechniques.map((t) => ({
                t,
                kw: `${t.name} ${t.mitre} ${t.desc}`.toLowerCase(),
              })),
            ).map(({ t, kw }) => (
              <CommandItem
                key={t.name}
                keywords={[kw]}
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
              tools.map((t) => ({
                t,
                kw: `${t.name} ${t.desc} ${t.use}`.toLowerCase(),
              })),
            ).map(({ t, kw }) => (
              <CommandItem
                key={t.name}
                keywords={[kw]}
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
              glossary.map((g) => ({
                g,
                kw: `${g.term} ${g.def}`.toLowerCase(),
              })),
            ).map(({ g, kw }) => (
              <CommandItem
                key={g.term}
                keywords={[kw]}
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
              tasks.map((t) => ({
                t,
                kw: `${t.title} ${t.brief}`.toLowerCase(),
              })),
            ).map(({ t, kw }) => (
              <CommandItem
                key={t.id}
                keywords={[kw]}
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
              flashcards.map((f, i) => ({
                f,
                kw: `${f.term} ${f.def}`.toLowerCase(),
                i,
              })),
            ).map(({ f, kw, i }) => (
              <CommandItem
                key={`fc-${i}`}
                keywords={[kw]}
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
