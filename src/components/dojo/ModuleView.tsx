'use client';

import { useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  ChevronLeft,
  ChevronRight,
  BookOpenCheck,
  ClipboardCheck,
  RotateCcw,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Progress } from '@/components/ui/progress';
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Label } from '@/components/ui/label';
import { ChapterBody } from './ChapterBody';
import { renderInline } from './inline';
import { ModuleIcon } from './ModuleIcon';
import { CryptoTaskCard } from './CryptoTaskCard';
import { DuckerzTaskCard } from './DuckerzTaskCard';
import type { PracticeTask } from '@/data/types';
import { moduleById, quizzes, tasks } from '@/lib/registry';
import { useDojoStore } from '@/lib/store';
import type { View } from '@/lib/views';

/* ============================ ТЕСТ ============================ */

export function QuizRunner({ moduleId }: { moduleId: string }) {
  const questions = quizzes[moduleId] ?? [];
  const { quizScores, setQuizResult } = useDojoStore();
  const [answers, setAnswers] = useState<Record<number, number>>({});
  const [submitted, setSubmitted] = useState(false);

  const score = useMemo(
    () => questions.reduce((acc, q, i) => acc + (answers[i] === q.correct ? 1 : 0), 0),
    [answers, questions],
  );

  if (questions.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        Тест для этого модуля ещё готовится.
      </p>
    );
  }

  const best = quizScores[moduleId];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-semibold">Тест модуля · {questions.length} вопросов</h3>
          <p className="text-sm text-muted-foreground mt-0.5">
            Выбери ответ на каждый вопрос — после проверки будут пояснения.
          </p>
        </div>
        {best ? (
          <Badge variant="outline" className="border-primary/50 text-primary">
            лучший результат: {best.best}/{best.total} · попыток: {best.attempts}
          </Badge>
        ) : null}
      </div>

      <div className="space-y-6">
        {questions.map((q, i) => {
          const picked = answers[i];
          return (
            <div key={i} className="rounded-xl border border-border bg-card p-4 md:p-5">
              <p className="font-medium text-sm leading-6">
                <span className="mono-code text-primary mr-2">{i + 1}.</span>
                {renderInline(q.q)}
              </p>
              <RadioGroup
                className="mt-3 space-y-2"
                value={picked === undefined ? '' : String(picked)}
                onValueChange={(v) =>
                  !submitted && setAnswers((a) => ({ ...a, [i]: Number(v) }))
                }
              >
                {q.options.map((opt, j) => {
                  const isCorrect = j === q.correct;
                  const isPicked = picked === j;
                  const cls = submitted
                    ? isCorrect
                      ? 'border-primary/60 bg-primary/10'
                      : isPicked
                        ? 'border-destructive/60 bg-destructive/10'
                        : ''
                    : isPicked
                      ? 'border-primary/50 bg-accent/50'
                      : '';
                  return (
                    <Label
                      key={j}
                      className={`flex items-start gap-3 rounded-lg border border-border px-3 py-2.5 text-sm leading-6 cursor-pointer hover:bg-muted/60 transition-colors ${cls}`}
                    >
                      <RadioGroupItem value={String(j)} className="mt-1" disabled={submitted} />
                      <span>{renderInline(opt)}</span>
                    </Label>
                  );
                })}
              </RadioGroup>
              {submitted ? (
                <p className="mt-3 text-sm leading-6 rounded-lg bg-muted/60 border border-border px-3 py-2 text-muted-foreground">
                  <span className="font-semibold text-accent-foreground">Пояснение: </span>
                  {renderInline(q.explain)}
                </p>
              ) : null}
            </div>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        {!submitted ? (
          <Button
            onClick={() => {
              setSubmitted(true);
              setQuizResult(moduleId, score, questions.length);
            }}
            disabled={Object.keys(answers).length < questions.length}
          >
            <ClipboardCheck className="h-4 w-4 mr-2" />
            Проверить ({Object.keys(answers).length}/{questions.length})
          </Button>
        ) : (
          <>
            <Badge
              variant="outline"
              className={`text-sm px-3 py-1.5 ${
                score === questions.length
                  ? 'border-primary text-primary bg-primary/10'
                  : 'text-foreground'
              }`}
            >
              Результат: {score}/{questions.length}
              {score === questions.length ? ' — чисто!' : ''}
            </Badge>
            <Button
              variant="outline"
              onClick={() => {
                setAnswers({});
                setSubmitted(false);
              }}
            >
              <RotateCcw className="h-4 w-4 mr-2" /> Пройти заново
            </Button>
          </>
        )}
      </div>
    </div>
  );
}

/* ============================ ЗАДАНИЯ ============================ */

function DifficultyBadge({ d }: { d: number }) {
  return (
    <Badge
      variant="outline"
      className="text-[10px] shrink-0"
      title={`Сложность ${d}/3`}
    >
      {'★'.repeat(d)}
      {'☆'.repeat(3 - d)}
    </Badge>
  );
}

export function TaskList({ moduleId }: { moduleId: string }) {
  const { tasksDone, toggleTask } = useDojoStore();
  const list = tasks.filter((t) => t.moduleId === moduleId);
  if (list.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        Практические задания для этого модуля ещё готовятся.
      </p>
    );
  }
  return (
    <div className="space-y-4">
      {list.map((t) =>
        t.crypto ? (
          <CryptoTaskCard
            key={t.id}
            task={t}
            done={tasksDone.includes(t.id)}
            onToggle={() => toggleTask(t.id)}
          />
        ) : t.duckerz ? (
          <DuckerzTaskCard
            key={t.id}
            task={t}
            done={tasksDone.includes(t.id)}
            onToggle={() => toggleTask(t.id)}
          />
        ) : (
          <PlainTaskCard
            key={t.id}
            task={t}
            done={tasksDone.includes(t.id)}
            onToggle={() => toggleTask(t.id)}
          />
        ),
      )}
    </div>
  );
}

function PlainTaskCard({
  task,
  done,
  onToggle,
}: {
  task: PracticeTask;
  done: boolean;
  onToggle: () => void;
}) {
  return (
    <div
      className={`rounded-xl border p-4 md:p-5 transition-colors ${
        done ? 'border-primary/50 bg-primary/5' : 'border-border bg-card'
      }`}
    >
      <div className="flex items-start gap-3">
        <Checkbox
          id={`task-${task.id}`}
          checked={done}
          onCheckedChange={onToggle}
          className="mt-1"
          aria-label={`Отметить задание: ${task.title}`}
        />
        <div className="flex-1">
          <label
            htmlFor={`task-${task.id}`}
            className="flex flex-wrap items-center gap-2 cursor-pointer"
          >
            <span className="font-semibold text-sm">{task.title}</span>
            <DifficultyBadge d={task.difficulty} />
          </label>
          <p className="text-sm text-muted-foreground mt-2 leading-6">
            {renderInline(task.brief)}
          </p>

          {task.steps.length > 0 && (
            <>
              <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mt-3 mb-1.5">
                Шаги
              </p>
              <ol className="list-decimal ml-5 space-y-1 text-sm leading-6 text-foreground/85">
                {task.steps.map((s, i) => (
                  <li key={i}>{renderInline(s)}</li>
                ))}
              </ol>
            </>
          )}

          <div className="flex flex-wrap gap-1.5 mt-3">
            {task.tools.map((tool) => (
              <Badge key={tool} variant="secondary" className="text-[10px]">
                {tool}
              </Badge>
            ))}
          </div>

          <p className="mt-3 text-sm rounded-lg border border-primary/40 bg-primary/10 px-3 py-2 text-accent-foreground leading-6">
            <span className="font-semibold">Готово, когда: </span>
            {renderInline(task.check)}
          </p>
        </div>
      </div>
    </div>
  );
}

/* ============================ МОДУЛЬ ============================ */

export function ModuleView({
  moduleId,
  tab,
  chapterId,
  onNavigate,
}: {
  moduleId: string;
  tab?: 'learn' | 'quiz' | 'tasks';
  chapterId?: string;
  onNavigate: (v: View) => void;
}) {
  const mod = moduleById(moduleId);
  const { chaptersRead, toggleChapter } = useDojoStore();
  const [openChapter, setOpenChapter] = useState<string | undefined>(chapterId);

  if (!mod) {
    return <p className="text-sm text-muted-foreground">Модуль не найден.</p>;
  }

  const done = mod.chapters.filter((c) => chaptersRead.includes(c.id)).length;
  const pct = mod.chapters.length ? (done / mod.chapters.length) * 100 : 0;
  const activeTab = tab ?? 'learn';

  const gotoChapter = (id: string | undefined) => {
    setOpenChapter(id);
    document.getElementById('module-top')?.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <div id="module-top" className="space-y-6">
      <header className="rounded-xl border border-border bg-gradient-to-b from-accent/40 to-card p-5 md:p-7">
        <div className="flex items-start gap-4">
          <div className="h-12 w-12 rounded-xl bg-primary/12 border border-primary/40 flex items-center justify-center shrink-0">
            <ModuleIcon name={mod.icon} className="h-6 w-6 text-primary" />
          </div>
          <div className="flex-1">
            <h1 className="text-xl md:text-2xl font-extrabold">{mod.title}</h1>
            <p className="text-sm md:text-[15px] text-muted-foreground mt-1.5 leading-6 max-w-3xl">
              {mod.tagline}
            </p>
            <div className="flex flex-wrap gap-2 mt-3">
              <Badge variant="secondary">{mod.chapters.length} глав</Badge>
              <Badge variant="secondary">{(quizzes[mod.id] ?? []).length} вопросов теста</Badge>
              <Badge variant="secondary">
                {tasks.filter((t) => t.moduleId === mod.id).length} заданий
              </Badge>
            </div>
          </div>
        </div>
        {mod.chapters.length > 0 && (
          <div className="mt-4">
            <div className="flex justify-between text-xs text-muted-foreground mb-1.5">
              <span>Теория</span>
              <span>
                {done}/{mod.chapters.length} глав · {Math.round(pct)}%
              </span>
            </div>
            <Progress value={pct} className="h-1.5" />
          </div>
        )}
      </header>

      <Tabs defaultValue={activeTab} value={activeTab} onValueChange={() => undefined} key={`${moduleId}-${activeTab}`}>
        <TabsList className="grid w-full max-w-md grid-cols-3">
          <TabsTrigger value="learn" onClick={() => onNavigate({ kind: 'module', moduleId })}>
            Теория
          </TabsTrigger>
          <TabsTrigger
            value="quiz"
            onClick={() => onNavigate({ kind: 'module', moduleId, tab: 'quiz' })}
          >
            Тест
          </TabsTrigger>
          <TabsTrigger
            value="tasks"
            onClick={() => onNavigate({ kind: 'module', moduleId, tab: 'tasks' })}
          >
            Задания
          </TabsTrigger>
        </TabsList>

        <TabsContent value="learn" className="mt-5">
          {mod.chapters.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              Главы этого модуля ещё готовятся — загляни позже.
            </p>
          ) : (
            <div className="space-y-4">
              {mod.chapters.map((c, i) => {
                const isOpen = openChapter === c.id;
                const isRead = chaptersRead.includes(c.id);
                return (
                  <div
                    key={c.id}
                    className="rounded-xl border border-border bg-card overflow-hidden"
                  >
                    <button
                      className="w-full flex items-center gap-3 px-4 md:px-5 py-3.5 text-left hover:bg-muted/50 transition-colors"
                      onClick={() => gotoChapter(isOpen ? undefined : c.id)}
                    >
                      <span className="mono-code text-xs text-muted-foreground w-6">
                        {String(i + 1).padStart(2, '0')}
                      </span>
                      {isRead ? (
                        <BookOpenCheck className="h-4 w-4 text-primary shrink-0" aria-label="Глава прочитана" />
                      ) : (
                        <span className="h-4 w-4 rounded-full border border-muted-foreground/40 shrink-0" aria-hidden />
                      )}
                      <span className="flex-1">
                        <span className="block text-sm font-medium">{c.title}</span>
                        <span className="block text-xs text-muted-foreground mt-0.5 line-clamp-1">
                          {c.summary}
                        </span>
                      </span>
                      {isOpen ? (
                        <ChevronLeft className="h-4 w-4 rotate-90 text-muted-foreground" />
                      ) : (
                        <ChevronRight className="h-4 w-4 text-muted-foreground" />
                      )}
                    </button>
                    <AnimatePresence initial={false}>
                      {isOpen && (
                        <motion.div
                          initial={{ height: 0, opacity: 0 }}
                          animate={{ height: 'auto', opacity: 1 }}
                          exit={{ height: 0, opacity: 0 }}
                          transition={{ duration: 0.22 }}
                          className="overflow-hidden"
                        >
                          <div className="px-4 md:px-6 pb-5 pt-1 border-t border-border/60">
                            <div className="mt-4">
                              <ChapterBody blocks={c.blocks} />
                            </div>
                            <div className="flex flex-wrap items-center justify-between gap-3 mt-6 pt-4 border-t border-border/60">
                              <label className="flex items-center gap-2.5 text-sm cursor-pointer select-none">
                                <Checkbox
                                  checked={isRead}
                                  onCheckedChange={() => toggleChapter(c.id)}
                                  aria-label="Отметить главу прочитанной"
                                />
                                Отметить как изученную
                              </label>
                              <div className="flex gap-2">
                                {i > 0 ? (
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => gotoChapter(mod.chapters[i - 1].id)}
                                  >
                                    <ChevronLeft className="h-4 w-4 mr-1" /> Пред.
                                  </Button>
                                ) : null}
                                {i < mod.chapters.length - 1 ? (
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    onClick={() => gotoChapter(mod.chapters[i + 1].id)}
                                  >
                                    След. <ChevronRight className="h-4 w-4 ml-1" />
                                  </Button>
                                ) : null}
                              </div>
                            </div>
                          </div>
                        </motion.div>
                      )}
                    </AnimatePresence>
                  </div>
                );
              })}
            </div>
          )}
        </TabsContent>

        <TabsContent value="quiz" className="mt-5">
          <QuizRunner moduleId={moduleId} />
        </TabsContent>

        <TabsContent value="tasks" className="mt-5">
          <TaskList moduleId={moduleId} />
        </TabsContent>
      </Tabs>
    </div>
  );
}
