'use client';

import { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Progress } from '@/components/ui/progress';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ModuleIcon } from './ModuleIcon';
import { QuizRunner, TaskList } from './ModuleView';
import { CryptoTaskCard } from './CryptoTaskCard';
import { modules, quizzes, flashcards, flashcardGroups, tasks } from '@/lib/registry';
import { useDojoStore } from '@/lib/store';
import type { View } from '@/lib/views';

/* ======================= ФЛЕШ-КАРТЫ ======================= */

function FlashcardDeck() {
  const { flashKnown, toggleFlash } = useDojoStore();
  const [group, setGroup] = useState('all');
  const [pos, setPos] = useState(0);
  const [flipped, setFlipped] = useState(false);

  const deck = useMemo(
    () =>
      flashcards
        .map((f, i) => ({ ...f, i }))
        .filter((f) => (group === 'all' ? true : f.group === group)),
    [group],
  );

  if (flashcards.length === 0) {
    return <p className="text-sm text-muted-foreground">Колода флеш-карт наполняется…</p>;
  }

  const card = deck[pos % deck.length];
  const knownInDeck = deck.filter((f) => flashKnown.includes(`${f.term}`)).length;

  const next = (markKnown?: boolean) => {
    if (markKnown) toggleFlash(card.term);
    setFlipped(false);
    setPos((p) => (p + 1) % deck.length);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-1.5">
        <button
          onClick={() => {
            setGroup('all');
            setPos(0);
            setFlipped(false);
          }}
          className={`rounded-full border px-2.5 py-1 text-xs transition-colors ${
            group === 'all'
              ? 'border-primary/60 bg-primary/15 text-primary font-medium'
              : 'border-border text-muted-foreground hover:bg-muted'
          }`}
        >
          все группы
        </button>
        {flashcardGroups.map((g) => (
          <button
            key={g}
            onClick={() => {
              setGroup(g);
              setPos(0);
              setFlipped(false);
            }}
            className={`rounded-full border px-2.5 py-1 text-xs transition-colors ${
              group === g
                ? 'border-primary/60 bg-primary/15 text-primary font-medium'
                : 'border-border text-muted-foreground hover:bg-muted'
            }`}
          >
            {g}
          </button>
        ))}
      </div>

      <div className="flex items-center justify-between text-xs text-muted-foreground">
        <span>
          Карта {(pos % deck.length) + 1} / {deck.length} · выучено {knownInDeck}/{deck.length}
        </span>
        <Progress
          value={deck.length ? (knownInDeck / deck.length) * 100 : 0}
          className="w-32 h-1.5"
        />
      </div>

      <div
        className="cursor-pointer select-none"
        onClick={() => setFlipped((f) => !f)}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') setFlipped((f) => !f);
        }}
        aria-label="Перевернуть карту"
      >
        <motion.div
          key={`${card.term}-${flipped}`}
          initial={{ rotateX: flipped ? 90 : 0, opacity: 0.4 }}
          animate={{ rotateX: 0, opacity: 1 }}
          transition={{ duration: 0.25 }}
          className="min-h-[220px] rounded-2xl border-2 border-primary/40 bg-gradient-to-b from-accent/40 to-card p-8 flex items-center justify-center text-center"
        >
          {flipped ? (
            <p className="text-[15px] leading-7 text-foreground/90 max-w-xl whitespace-pre-line">
              {card.def}
            </p>
          ) : (
            <p className="mono-code text-xl md:text-2xl font-bold text-primary">
              {card.term}
            </p>
          )}
        </motion.div>
      </div>

      <div className="flex flex-wrap justify-center gap-3">
        <Button variant="outline" onClick={() => next(false)}>
          Повторю позже
        </Button>
        <Button onClick={() => next(true)}>
          <span className="mr-1">✓</span> Знаю ({flashKnown.includes(card.term) ? 'уже отмечено' : 'отметить'})
        </Button>
      </div>
      <p className="text-center text-xs text-muted-foreground">
        Клик по карте — перевернуть. Термин → определение → самопроверка.
      </p>
    </div>
  );
}

/* ======================= ХАБ ТЕСТОВ ======================= */

function QuizHub({ onNavigate }: { onNavigate: (v: View) => void }) {
  const { quizScores } = useDojoStore();
  const [selected, setSelected] = useState<string | null>(null);

  if (selected) {
    const mod = modules.find((m) => m.id === selected);
    return (
      <div className="space-y-5">
        <Button variant="ghost" size="sm" onClick={() => setSelected(null)}>
          ← Все тесты
        </Button>
        <QuizRunner moduleId={selected} />
        <p className="text-xs text-muted-foreground">
          Модуль: {mod?.title ?? selected}
        </p>
      </div>
    );
  }

  return (
    <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
      {modules.map((m) => {
        const qcount = (quizzes[m.id] ?? []).length;
        const score = quizScores[m.id];
        return (
          <button
            key={m.id}
            onClick={() => setSelected(m.id)}
            disabled={qcount === 0}
            className="rounded-xl border border-border bg-card p-4 text-left hover:border-primary/50 transition-colors disabled:opacity-50 disabled:hover:border-border"
          >
            <div className="flex items-center gap-3">
              <ModuleIcon name={m.icon} className="h-4 w-4 text-primary" />
              <p className="text-sm font-medium flex-1 truncate">{m.title}</p>
              {score ? (
                <Badge
                  variant="outline"
                  className={`text-[10px] ${
                    score.best === score.total
                      ? 'border-primary text-primary'
                      : 'text-muted-foreground'
                  }`}
                >
                  {score.best}/{score.total}
                </Badge>
              ) : null}
            </div>
            <p className="text-xs text-muted-foreground mt-2">
              {qcount > 0 ? `${qcount} вопросов` : 'тест готовится'}
              {score ? ` · попыток: ${score.attempts}` : ''}
            </p>
          </button>
        );
      })}
    </div>
  );
}

/* ======================= ЗДАНИЯ ======================= */

function TaskBoard({ onNavigate }: { onNavigate: (v: View) => void }) {
  const { tasksDone } = useDojoStore();
  return (
    <div className="space-y-8">
      {modules.map((m) => {
        const mtasks = tasks.filter((t) => t.moduleId === m.id);
        if (mtasks.length === 0) return null;
        const doneCount = mtasks.filter((t) => tasksDone.includes(t.id)).length;
        return (
          <section key={m.id}>
            <div className="flex items-center gap-3 mb-3">
              <ModuleIcon name={m.icon} className="h-4 w-4 text-primary" />
              <h2 className="font-semibold">{m.title}</h2>
              <span className="text-xs text-muted-foreground">
                {doneCount}/{mtasks.length}
              </span>
              <div className="flex-1" />
              <Button
                variant="ghost"
                size="sm"
                onClick={() => onNavigate({ kind: 'module', moduleId: m.id, tab: 'tasks' })}
              >
                открыть модуль
              </Button>
            </div>
            <TaskList moduleId={m.id} />
          </section>
        );
      })}
      {tasks.length === 0 ? (
        <p className="text-sm text-muted-foreground">Задания наполняются…</p>
      ) : null}
    </div>
  );
}

/* ======================= ОБУЧАЮЩИЙ РАЗДЕЛ ======================= */

export function TrainingView({
  tab,
  onNavigate,
}: {
  tab: 'quiz' | 'flashcards' | 'tasks';
  onNavigate: (v: View) => void;
}) {
  const { tasksDone } = useDojoStore();
  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl md:text-3xl font-extrabold">Тренажёр</h1>
        <p className="mt-2 text-[15px] text-muted-foreground max-w-3xl leading-7">
          Тесты после каждого модуля, флеш-карты для терминов и практические задания для
          лаборатории. Всё с отметками прогресса — работай по кругу: теория → тест → практика.
        </p>
        <p className="mt-1 text-xs text-muted-foreground">
          Заданий выполнено: {tasksDone.length}/{tasks.length}
        </p>
      </header>

      <Tabs value={tab} onValueChange={() => undefined} key={tab}>
        <TabsList className="grid w-full max-w-md grid-cols-3">
          <TabsTrigger
            value="quiz"
            onClick={() => onNavigate({ kind: 'training', tab: 'quiz' })}
          >
            Тесты
          </TabsTrigger>
          <TabsTrigger
            value="flashcards"
            onClick={() => onNavigate({ kind: 'training', tab: 'flashcards' })}
          >
            Флеш-карты
          </TabsTrigger>
          <TabsTrigger
            value="tasks"
            onClick={() => onNavigate({ kind: 'training', tab: 'tasks' })}
          >
            Задания
          </TabsTrigger>
        </TabsList>
      </Tabs>

      {tab === 'quiz' && <QuizHub onNavigate={onNavigate} />}
      {tab === 'flashcards' && <FlashcardDeck />}
      {tab === 'tasks' && <TaskBoard onNavigate={onNavigate} />}
    </div>
  );
}
