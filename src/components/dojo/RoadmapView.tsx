'use client';

import { CheckCircle2, CircleDashed } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { modules, roadmap, tasks } from '@/lib/registry';
import { useDojoStore } from '@/lib/store';
import { ModuleIcon } from './ModuleIcon';
import type { View } from '@/lib/views';

export function RoadmapView({ onNavigate }: { onNavigate: (v: View) => void }) {
  const { chaptersRead, quizScores, tasksDone } = useDojoStore();

  return (
    <div className="space-y-8">
      <header>
        <h1 className="text-2xl md:text-3xl font-extrabold">Путь додзё</h1>
        <p className="mt-2 max-w-3xl text-[15px] leading-7 text-muted-foreground">
          Гибридная программа: путь из {roadmap.length} стадий задаёт порядок освоения, а
          модули и базы данных служат справочником на всю оставшуюся жизнь. Стадия
          считается пройденной, когда прочитаны все её главы, сдан тест каждого модуля и
          выполнены практические задания.
        </p>
      </header>

      <div className="relative">
        {/* вертикальная линия */}
        <div
          className="absolute left-[19px] top-2 bottom-2 w-px bg-border"
          aria-hidden
        />
        <div className="space-y-8">
          {roadmap.map((st) => {
            const mods = st.modules
              .map((id) => modules.find((m) => m.id === id))
              .filter(Boolean) as typeof modules;
            const chIds = mods.flatMap((m) => m.chapters.map((c) => c.id));
            const done = chIds.filter((id) => chaptersRead.includes(id)).length;
            const quizzesDone = mods.filter((m) => quizScores[m.id]).length;
            const quizTotal = mods.length;
            const stageTasks = mods.reduce(
              (a, m) => a + tasksDone.filter((t) => t.startsWith(m.id)).length,
              0,
            );
            const taskTotal = mods.reduce(
              (a, m) => a + tasks.filter((t) => t.moduleId === m.id).length,
              0,
            );
            const complete =
              chIds.length > 0 &&
              done === chIds.length &&
              quizzesDone === quizTotal;
            const pct = chIds.length ? Math.round((done / chIds.length) * 100) : 0;

            return (
              <div key={st.id} className="relative pl-12">
                <div className="absolute left-0 top-0">
                  {complete ? (
                    <CheckCircle2 className="h-10 w-10 text-primary" aria-label="Стадия пройдена" />
                  ) : (
                    <CircleDashed className="h-10 w-10 text-muted-foreground/60" aria-label="Стадия в процессе" />
                  )}
                </div>
                <div className="rounded-xl border border-border bg-card p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <h2 className="text-lg font-bold">{st.title}</h2>
                      <p className="text-sm text-muted-foreground mt-1 max-w-2xl leading-6">
                        {st.goal}
                      </p>
                    </div>
                    <Badge
                      variant="outline"
                      className={
                        complete
                          ? 'border-primary/60 text-primary bg-primary/10'
                          : 'text-muted-foreground'
                      }
                    >
                      {complete ? 'пройдено' : `${pct}%`}
                    </Badge>
                  </div>

                  <div className="mt-4 grid gap-3 md:grid-cols-2">
                    {mods.map((m) => {
                      const mdone = m.chapters.filter((c) =>
                        chaptersRead.includes(c.id),
                      ).length;
                      const mpct = m.chapters.length
                        ? Math.round((mdone / m.chapters.length) * 100)
                        : 0;
                      return (
                        <button
                          key={m.id}
                          onClick={() => onNavigate({ kind: 'module', moduleId: m.id })}
                          className="flex items-center gap-3 rounded-lg border border-border bg-background/40 p-3 text-left hover:border-primary/50 transition-colors"
                        >
                          <ModuleIcon name={m.icon} className="h-4 w-4 text-primary shrink-0" />
                          <div className="flex-1 min-w-0">
                            <p className="text-sm font-medium truncate">{m.title}</p>
                            <p className="text-[11px] text-muted-foreground mt-0.5">
                              глав {mdone}/{m.chapters.length}
                              {quizScores[m.id]
                                ? ` · тест ${quizScores[m.id].best}/${quizScores[m.id].total}`
                                : ' · тест не сдан'}
                            </p>
                          </div>
                          <div className="w-16 shrink-0">
                            <Progress value={mpct} className="h-1.5" />
                          </div>
                        </button>
                      );
                    })}
                  </div>

                  <p className="mt-4 text-sm">
                    <span className="text-muted-foreground">Результат стадии: </span>
                    <span className="text-accent-foreground">{st.outcome}</span>
                  </p>
                  <p className="mt-1 text-xs text-muted-foreground">
                    тесты: {quizzesDone}/{quizTotal} · задания: {stageTasks}/{taskTotal}
                  </p>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
