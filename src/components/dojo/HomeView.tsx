'use client';

import { motion } from 'framer-motion';
import { ArrowRight, Database, Dumbbell, Search } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Card,
  CardContent,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Progress } from '@/components/ui/progress';
import {
  modules,
  events,
  apis,
  structures,
  artifacts,
  adtechniques,
  tools,
  glossary,
  flashcards,
  tasks,
  quizzes,
  roadmap,
} from '@/lib/registry';
import { useDojoStore } from '@/lib/store';
import { ModuleIcon } from './ModuleIcon';
import { CATEGORY_LABELS, CATEGORY_ORDER } from '@/data/types';
import type { View } from '@/lib/views';

function Stat({ value, label }: { value: number | string; label: string }) {
  return (
    <div className="rounded-lg border border-border bg-card px-3 py-2.5 text-center min-w-[92px]">
      <p className="text-xl font-bold text-primary mono-code">{value}</p>
      <p className="text-[11px] text-muted-foreground leading-tight mt-0.5">{label}</p>
    </div>
  );
}

export function HomeView({ onNavigate }: { onNavigate: (v: View) => void }) {
  const { chaptersRead, quizScores, tasksDone } = useDojoStore();
  const totalCh = modules.reduce((a, m) => a + m.chapters.length, 0);
  const quizCount = Object.values(quizzes).reduce((a, arr) => a + arr.length, 0);
  const readPct = totalCh ? Math.round((chaptersRead.length / totalCh) * 100) : 0;

  const stats = [
    { v: modules.length, l: 'модулей' },
    { v: totalCh, l: 'глав теории' },
    { v: events.length, l: 'событий в базе' },
    { v: apis.length, l: 'API-карточек' },
    { v: structures.length, l: 'структур системы' },
    { v: artifacts.length, l: 'артефактов' },
    { v: adtechniques.length, l: 'AD-техник' },
    { v: tools.length, l: 'инструментов' },
    { v: quizCount, l: 'вопросов тестов' },
    { v: flashcards.length, l: 'флеш-карт' },
    { v: tasks.length, l: 'заданий' },
    { v: glossary.length, l: 'терминов' },
  ];

  return (
    <div className="space-y-10">
      {/* HERO */}
      <section className="relative overflow-hidden rounded-2xl border border-border bg-gradient-to-b from-accent/50 to-card p-6 md:p-10">
        <div
          className="pointer-events-none absolute inset-0 opacity-[0.13]"
          style={{
            backgroundImage:
              'repeating-linear-gradient(0deg, transparent, transparent 27px, oklch(0.74 0.16 162 / 0.5) 28px, transparent 29px)',
          }}
          aria-hidden
        />
        <div className="relative">
          <Badge variant="outline" className="mb-4 border-primary/50 text-primary">
            CTF Learning Club · учимся вместе
          </Badge>
          <h1 className="text-3xl md:text-5xl font-extrabold tracking-tight leading-tight">
            CTF <span className="text-primary dojo-glow">Learning</span>{' '}
            <span className="text-primary dojo-glow">Club</span>
          </h1>
          <p className="mt-4 max-w-2xl text-[15px] leading-7 text-muted-foreground">
            Пять категорий, один клуб: Windows и Active Directory (ядро, API, PE,
            телеметрия, война домена, полигон), криптография (от XOR до RSA и сетей
            Фестеля — каждая формула с выводом и исполняемым примером), реверс-инжиниринг
            (статика, динамика, анти-отладка, инсталляторы и PyInstaller, JNI), pwn
            (от кадра стека до канареек, ROP, format string и кучи — на задачах pwn-сезона
            spbctf.ru) и форензика (артефакты ФС и реестра, память, MFT/USN, таймлайн, TSK).
            Теория с примерами, тесты и практические задания — в одном месте.
          </p>
          <div className="mt-6 flex flex-wrap gap-3">
            <Button onClick={() => onNavigate({ kind: 'roadmap' })} className="gap-2">
              Начать путь <ArrowRight className="h-4 w-4" />
            </Button>
            <Button
              variant="outline"
              onClick={() => onNavigate({ kind: 'explorer', tab: 'events' })}
              className="gap-2"
            >
              <Database className="h-4 w-4" /> База событий
            </Button>
            <Button
              variant="outline"
              onClick={() => onNavigate({ kind: 'training', tab: 'tasks' })}
              className="gap-2"
            >
              <Dumbbell className="h-4 w-4" /> Тренажёр
            </Button>
          </div>
          <div className="mt-7 flex flex-wrap gap-2">
            {stats.map((s) => (
              <Stat key={s.l} value={s.v} label={s.l} />
            ))}
          </div>
        </div>
      </section>

      {/* ПРОГРЕСС */}
      {totalCh > 0 && (
        <section className="rounded-xl border border-border bg-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-semibold">Твой прогресс</h2>
              <p className="text-sm text-muted-foreground mt-0.5">
                Прочитано глав: {chaptersRead.length}/{totalCh} · тестов сдано:{' '}
                {Object.keys(quizScores).length}/{modules.length} · заданий выполнено:{' '}
                {tasksDone.length}/{tasks.length}
              </p>
            </div>
            <div className="w-full md:w-80">
              <Progress value={readPct} className="h-2" />
              <p className="text-right text-xs text-muted-foreground mt-1">{readPct}% теории</p>
            </div>
          </div>
        </section>
      )}

      {/* ПУТЬ (превью стадий) */}
      <section>
        <div className="flex items-end justify-between mb-4">
          <div>
            <h2 className="text-xl font-bold">Путь додзё</h2>
            <p className="text-sm text-muted-foreground mt-1">
              {roadmap.length} стадий: от архитектуры Windows до собственного полигона
            </p>
          </div>
          <Button variant="ghost" size="sm" onClick={() => onNavigate({ kind: 'roadmap' })}>
            весь путь <ArrowRight className="h-3.5 w-3.5" />
          </Button>
        </div>
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
          {roadmap.map((st, i) => (
            <motion.div
              key={st.id}
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: i * 0.05 }}
            >
              <button
                className="w-full text-left rounded-xl border border-border bg-card p-4 hover:border-primary/50 transition-colors h-full"
                onClick={() => onNavigate({ kind: 'roadmap' })}
              >
                <p className="mono-code text-xs text-primary">0{i + 1}</p>
                <p className="font-semibold text-sm mt-1">{st.title.replace(/^Стадия \d+ — /, '')}</p>
                <p className="text-xs text-muted-foreground mt-1.5 leading-5 line-clamp-3">
                  {st.goal}
                </p>
              </button>
            </motion.div>
          ))}
        </div>
      </section>

      {/* МОДУЛИ */}
      <section>
        <h2 className="text-xl font-bold mb-1">Модули</h2>
        <p className="text-sm text-muted-foreground mb-4">
          Каждый модуль: главы теории + тест + практические задания
        </p>
        {CATEGORY_ORDER.map((cat) => (
        <div key={cat} className="mb-6">
          <h3 className="text-sm font-bold uppercase tracking-wider text-primary/80 mb-3">
            {CATEGORY_LABELS[cat]} · {modules.filter((m) => (m.category ?? 'windows') === cat).length}
          </h3>
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {modules.filter((m) => (m.category ?? 'windows') === cat).map((m, i) => {
            const done = m.chapters.filter((c) => chaptersRead.includes(c.id)).length;
            const mpct = m.chapters.length ? (done / m.chapters.length) * 100 : 0;
            const quiz = quizScores[m.id];
            return (
              <motion.div
                key={m.id}
                initial={{ opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: Math.min(i * 0.04, 0.4) }}
              >
                <Card
                  className="h-full hover:border-primary/50 transition-colors cursor-pointer"
                  onClick={() => onNavigate({ kind: 'module', moduleId: m.id })}
                >
                  <CardHeader className="pb-3">
                    <div className="flex items-start gap-3">
                      <div className="h-10 w-10 rounded-lg bg-primary/12 border border-primary/30 flex items-center justify-center shrink-0">
                        <ModuleIcon name={m.icon} className="h-5 w-5 text-primary" />
                      </div>
                      <div>
                        <CardTitle className="text-[15px] leading-snug">{m.title}</CardTitle>
                        <p className="text-xs text-muted-foreground mt-1 leading-5 line-clamp-2">
                          {m.tagline}
                        </p>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="pb-3">
                    <Progress value={mpct} className="h-1.5" />
                  </CardContent>
                  <CardFooter className="text-xs text-muted-foreground gap-2">
                    <span>{m.chapters.length} глав</span>
                    <span>·</span>
                    <span>{(quizzes[m.id] ?? []).length} вопросов</span>
                    {quiz ? (
                      <>
                        <span>·</span>
                        <Badge
                          variant="outline"
                          className="text-[10px] px-1.5 border-primary/40 text-primary"
                        >
                          тест {quiz.best}/{quiz.total}
                        </Badge>
                      </>
                    ) : null}
                  </CardFooter>
                </Card>
                </motion.div>
              );
            })}
          </div>
        </div>
        ))}
      </section>

      {/* КАК ПОЛЬЗОВАТЬСЯ */}
      <section className="grid gap-4 md:grid-cols-3">
        {[
          {
            icon: <ArrowRight className="h-4 w-4" />,
            t: '1. Иди по стадиям',
            d: 'Путь додзё ведёт от архитектуры Windows к собственному полигону. Каждая стадия — 1-2 модуля с главами, тестом и заданиями.',
          },
          {
            icon: <Search className="h-4 w-4" />,
            t: '2. Пользуйся базой',
            d: 'Каталоги событий, API, структур, артефактов и AD-техник — справочник для ежедневной работы. Ctrl+K ищет везде.',
          },
          {
            icon: <Dumbbell className="h-4 w-4" />,
            t: '3. Тренируйся',
            d: 'Тесты после каждого модуля, флеш-карты для терминов и практические задания в лаборатории закрепляют навык.',
          },
        ].map((c) => (
          <div key={c.t} className="rounded-xl border border-border bg-card p-5">
            <div className="h-8 w-8 rounded-lg bg-primary/12 border border-primary/30 flex items-center justify-center text-primary mb-3">
              {c.icon}
            </div>
            <p className="font-semibold text-sm">{c.t}</p>
            <p className="text-sm text-muted-foreground mt-1.5 leading-6">{c.d}</p>
          </div>
        ))}
      </section>
    </div>
  );
}
