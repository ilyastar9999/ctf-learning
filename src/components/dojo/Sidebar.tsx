'use client';

import { ShieldHalf } from 'lucide-react';
import { modules } from '@/lib/registry';
import { CATEGORY_LABELS, CATEGORY_ORDER } from '@/data/types';
import { useDojoStore } from '@/lib/store';
import { ModuleIcon } from './ModuleIcon';
import type { ExplorerTab, View } from '@/lib/views';

const CATEGORY_ORDER_IDS = CATEGORY_ORDER;

function NavLabel({ children }: { children: React.ReactNode }) {
  return (
    <p className="px-3 pt-4 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground/80">
      {children}
    </p>
  );
}

export function Sidebar({
  view,
  onNavigate,
}: {
  view: View;
  onNavigate: (v: View) => void;
}) {
  const { chaptersRead, quizScores } = useDojoStore();

  const btnCls = (active: boolean) =>
    `w-full text-left flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors ${
      active
        ? 'bg-accent text-accent-foreground font-medium border border-primary/30'
        : 'text-foreground/75 hover:bg-muted hover:text-foreground'
    }`;

  const isActiveModule = (id: string) => view.kind === 'module' && view.moduleId === id;

  const byCategory = (cat: (typeof CATEGORY_ORDER_IDS)[number]) =>
    modules.filter((m) => (m.category ?? 'windows') === cat);

  const explorerItems: { tab: ExplorerTab; label: string }[] = [
    { tab: 'events', label: 'Журналы событий' },
    { tab: 'apis', label: 'WinAPI и NT API' },
    { tab: 'structures', label: 'Структуры системы' },
    { tab: 'artifacts', label: 'Артефакты' },
    { tab: 'ad', label: 'AD-матрица атак' },
    { tab: 'tools', label: 'Инструменты' },
    { tab: 'glossary', label: 'Глоссарий' },
  ];

  return (
    <nav className="flex flex-col h-full overflow-y-auto py-3" aria-label="Навигация додзё">
      <div className="px-3">
        <button
          className={btnCls(view.kind === 'home')}
          onClick={() => onNavigate({ kind: 'home' })}
        >
          <ShieldHalf className="h-4 w-4 text-primary" />
          Главная
        </button>
        <button
          className={`${btnCls(view.kind === 'roadmap')} mt-1`}
          onClick={() => onNavigate({ kind: 'roadmap' })}
        >
          <span className="text-primary font-bold w-4 text-center text-xs">›</span>
          Путь додзё
        </button>
      </div>

      <NavLabel>Модули · {modules.length}</NavLabel>
      <div className="px-3 space-y-0.5">
        {CATEGORY_ORDER_IDS.map((cat) => (
          <div key={cat}>
            <p className="pt-3 pb-1 text-[10.5px] font-bold uppercase tracking-wider text-primary/70">
              {CATEGORY_LABELS[cat]}
            </p>
            {byCategory(cat).map((m) => {
          const done = m.chapters.filter((c) => chaptersRead.includes(c.id)).length;
          const quiz = quizScores[m.id];
          return (
            <button
              key={m.id}
              className={`${btnCls(isActiveModule(m.id))} ${m.chapters.length === 0 ? 'opacity-50' : ''}`}
              onClick={() => onNavigate({ kind: 'module', moduleId: m.id })}
            >
              <ModuleIcon name={m.icon} className="h-4 w-4 shrink-0 text-primary/80" />
              <span className="flex-1 truncate">{m.title}</span>
              <span className="text-[10px] text-muted-foreground shrink-0 flex items-center gap-1">
                {done}/{m.chapters.length}
                {quiz ? <span className="text-primary">✓</span> : null}
              </span>
            </button>
          );
            })}
          </div>
        ))}
      </div>

      <NavLabel>База данных</NavLabel>
      <div className="px-3 space-y-0.5">
        {explorerItems.map((e) => (
          <button
            key={e.tab}
            className={btnCls(view.kind === 'explorer' && view.tab === e.tab)}
            onClick={() => onNavigate({ kind: 'explorer', tab: e.tab })}
          >
            <span className="h-1.5 w-1.5 rounded-full bg-primary/60" aria-hidden />
            {e.label}
          </button>
        ))}
      </div>

      <NavLabel>Тренажёр</NavLabel>
      <div className="px-3 space-y-0.5 pb-6">
        {(
          [
            ['quiz', 'Тесты'],
            ['flashcards', 'Флеш-карты'],
            ['tasks', 'Практические задания'],
          ] as const
        ).map(([tab, label]) => (
          <button
            key={tab}
            className={btnCls(view.kind === 'training' && view.tab === tab)}
            onClick={() => onNavigate({ kind: 'training', tab })}
          >
            <span className="h-1.5 w-1.5 rounded-full bg-primary/60" aria-hidden />
            {label}
          </button>
        ))}
      </div>
    </nav>
  );
}
