'use client';

import { useMemo, useState } from 'react';
import {
  ChevronRight,
  Check,
  Copy,
  Eye,
  Flame,
  GraduationCap,
  Lightbulb,
  Loader2,
  Play,
  RotateCcw,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { runPython } from '@/lib/usePyodide';
import { PyRunner } from './PyRunner';
import { renderInline } from './inline';
import type { PracticeTask } from '@/data/types';

type Crypto = NonNullable<PracticeTask['crypto']>;

function DifficultyBadge({ d }: { d: 1 | 2 | 3 }) {
  const conf = {
    1: { label: 'лёгкая', cls: 'border-emerald-500/50 text-emerald-400' },
    2: { label: 'средняя', cls: 'border-amber-500/50 text-amber-400' },
    3: { label: 'сложная', cls: 'border-rose-500/50 text-rose-400' },
  } as const;
  const c = conf[d];
  return (
    <Badge
      variant="outline"
      className={`text-[10px] px-1.5 py-0 ${c.cls}`}
    >
      {c.label}
    </Badge>
  );
}

function KindBadge({ kind }: { kind: Crypto['kind'] }) {
  return kind === 'warmup' ? (
    <Badge className="text-[10px] px-1.5 py-0 gap-1 bg-sky-500/15 text-sky-400 border border-sky-500/40 hover:bg-sky-500/15">
      <GraduationCap className="h-3 w-3" aria-hidden />
      подводящая
    </Badge>
  ) : (
    <Badge className="text-[10px] px-1.5 py-0 gap-1 bg-primary/15 text-primary border border-primary/40 hover:bg-primary/15">
      <Flame className="h-3 w-3" aria-hidden />
      боевая
    </Badge>
  );
}

function GivenBlock({ title, text }: { title: string; text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard может быть недоступен на file:// */
    }
  };
  return (
    <div className="rounded-lg border border-border overflow-hidden">
      <div className="px-4 py-2 text-xs font-medium text-muted-foreground border-b border-border/60 bg-muted/30 flex items-center justify-between gap-2">
        <span className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-full bg-amber-500/80" aria-hidden />
          {title}
        </span>
        <button
          onClick={copy}
          className="inline-flex items-center gap-1 text-[11px] hover:text-foreground transition-colors"
          aria-label="Скопировать артефакт"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3" aria-hidden /> скопировано
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" aria-hidden /> копировать
            </>
          )}
        </button>
      </div>
      <pre className="mono-code text-[13px] leading-6 overflow-x-auto p-4 text-amber-100/90 whitespace-pre-wrap break-all">
        {text}
      </pre>
    </div>
  );
}

function StarterBlock({ code }: { code: string }) {
  const [state, setState] = useState<'idle' | 'loading' | 'done'>('idle');
  const [out, setOut] = useState<{ ok: boolean; text: string } | null>(null);

  const run = async () => {
    setState('loading');
    setOut(null);
    try {
      const res = await runPython(code);
      setOut({ ok: res.ok, text: res.out });
    } catch {
      setOut({
        ok: false,
        text: 'Pyodide недоступен без сети. Запусти код локально: python3.',
      });
    } finally {
      setState('done');
    }
  };

  return (
    <div className="rounded-lg border border-border overflow-hidden">
      <div className="px-4 py-2 text-xs font-medium text-muted-foreground border-b border-border/60 bg-muted/30 flex items-center justify-between gap-2">
        <span className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-full bg-sky-500/80" aria-hidden />
          Заготовка (Python в браузере)
        </span>
        <div className="flex items-center gap-1">
          {state === 'done' && (
            <button
              onClick={() => {
                setState('idle');
                setOut(null);
              }}
              className="inline-flex items-center gap-1 text-[11px] hover:text-foreground"
              aria-label="Сбросить заготовку"
            >
              <RotateCcw className="h-3 w-3" aria-hidden /> сброс
            </button>
          )}
          <Button
            size="sm"
            variant="outline"
            onClick={run}
            disabled={state === 'loading'}
            className="gap-1.5 h-6 px-2.5 text-[11px] border-emerald-500/40 text-emerald-400 hover:bg-emerald-500/10 hover:text-emerald-300"
          >
            {state === 'loading' ? (
              <Loader2 className="h-3 w-3 animate-spin" aria-hidden />
            ) : (
              <Play className="h-3 w-3" aria-hidden />
            )}
            Запустить
          </Button>
        </div>
      </div>
      <pre className="mono-code text-[12.5px] leading-6 overflow-x-auto p-4 text-emerald-100/90 whitespace-pre">
        {code}
      </pre>
      {out && (
        <pre
          className={`mono-code text-[12.5px] leading-6 border-t px-4 py-3 overflow-x-auto whitespace-pre-wrap ${
            out.ok
              ? 'border-border/60 bg-emerald-500/5 text-emerald-200'
              : 'border-border/60 bg-destructive/5 text-red-300'
          }`}
        >
          {out.text}
        </pre>
      )}
    </div>
  );
}

/**
 * Интерактивная крипто-задача: артефакт → подсказки (прогрессивно) →
 * заготовка с запуском в браузере → ввод флага → разбор решения.
 */
export function CryptoTaskCard({
  task,
  done,
  onToggle,
}: {
  task: PracticeTask;
  done: boolean;
  onToggle: () => void;
}) {
  const crypto = task.crypto!;
  const [hintCount, setHintCount] = useState(0);
  const [flag, setFlag] = useState('');
  const [status, setStatus] = useState<'none' | 'ok' | 'bad'>('none');
  const [showSolution, setShowSolution] = useState(false);
  const code = useMemo(() => crypto.starter ?? crypto.solution, [crypto]);

  const submit = () => {
    const ok = flag.trim() === crypto.flag;
    setStatus(ok ? 'ok' : 'bad');
    if (ok && !done) onToggle();
  };

  return (
    <div
      className={`rounded-xl border transition-colors ${
        done
          ? 'border-emerald-500/50 bg-emerald-500/5'
          : 'border-border bg-card'
      }`}
    >
      {/* шапка */}
      <div className="flex flex-wrap items-center gap-2 px-4 md:px-5 pt-4">
        <Checkbox
          id={`task-${task.id}`}
          checked={done}
          onCheckedChange={onToggle}
          aria-label={`Отметить задание: ${task.title}`}
          className="mt-0.5"
        />
        <label
          htmlFor={`task-${task.id}`}
          className="font-semibold text-sm cursor-pointer"
        >
          {task.title}
        </label>
        <KindBadge kind={crypto.kind} />
        <DifficultyBadge d={task.difficulty} />
        {done && (
          <Badge className="text-[10px] px-1.5 py-0 bg-emerald-500/15 text-emerald-400 border border-emerald-500/40 hover:bg-emerald-500/15">
            решена
          </Badge>
        )}
      </div>

      <p className="px-4 md:px-5 pt-3 text-sm text-muted-foreground leading-6">
        {renderInline(task.brief)}
      </p>

      {/* артефакт */}
      <div className="px-4 md:px-5 pt-4">
        <GivenBlock title={crypto.givenTitle} text={crypto.given} />
      </div>

      {/* заготовка */}
      {crypto.starter && (
        <div className="px-4 md:px-5 pt-4">
          <StarterBlock code={crypto.starter} />
        </div>
      )}

      {/* подсказки */}
      <div className="px-4 md:px-5 pt-4">
        {hintCount > 0 && (
          <ol className="space-y-1.5 mb-3">
            {crypto.hints.slice(0, hintCount).map((h, i) => (
              <li
                key={i}
                className="flex gap-2 text-sm leading-6 text-foreground/80"
              >
                <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500" aria-hidden />
                <span>{renderInline(h)}</span>
              </li>
            ))}
          </ol>
        )}
        {hintCount < crypto.hints.length ? (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => setHintCount((c) => c + 1)}
            className="gap-1.5 h-7 text-xs text-amber-400/90 hover:text-amber-300 hover:bg-amber-500/10"
          >
            <Lightbulb className="h-3.5 w-3.5" aria-hidden />
            Подсказка {hintCount + 1} / {crypto.hints.length}
            <ChevronRight className="h-3 w-3" aria-hidden />
          </Button>
        ) : (
          <span className="text-[11px] text-muted-foreground">
            подсказки исчерпаны
          </span>
        )}
      </div>

      {/* флаг */}
      <div className="px-4 md:px-5 py-4 mt-1 border-t border-border/60 flex flex-wrap items-center gap-2">
        <Input
          value={flag}
          onChange={(e) => {
            setFlag(e.target.value);
            setStatus('none');
          }}
          onKeyDown={(e) => e.key === 'Enter' && submit()}
          placeholder="silCTF{...}"
          className={`mono-code h-9 max-w-sm text-[13px] ${
            status === 'ok'
              ? 'border-emerald-500/60 focus-visible:ring-emerald-500/40'
              : status === 'bad'
                ? 'border-destructive/60 focus-visible:ring-destructive/40'
                : ''
          }`}
          aria-label="Ввод флага"
        />
        <Button size="sm" onClick={submit} className="h-9">
          Проверить
        </Button>
        {status === 'ok' && (
          <span className="text-xs text-emerald-400 flex items-center gap-1">
            <Check className="h-3.5 w-3.5" aria-hidden /> верно — задача решена
          </span>
        )}
        {status === 'bad' && (
          <span className="text-xs text-red-400">не тот флаг, попробуй ещё</span>
        )}
        <Button
          size="sm"
          variant="ghost"
          onClick={() => setShowSolution((v) => !v)}
          className="ml-auto gap-1.5 h-7 text-xs text-muted-foreground hover:text-foreground"
        >
          <Eye className="h-3.5 w-3.5" aria-hidden />
          {showSolution ? 'Скрыть разбор' : 'Разбор решения'}
        </Button>
      </div>

      {/* решение */}
      {showSolution && (
        <div className="px-4 md:px-5 pb-5">
          <div className="rounded-lg border border-border overflow-hidden bg-[oklch(0.13_0.008_160)]">
            <div className="px-4 py-2 text-xs font-medium text-muted-foreground border-b border-border/60 bg-muted/30 flex items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-violet-500/80" aria-hidden />
              Разбор решения
            </div>
            {crypto.attackIdea && (
              <div className="px-4 pt-3 pb-1 text-[13px] leading-6 text-foreground/85 border-b border-border/40 mb-2">
                {renderInline(crypto.attackIdea)}
              </div>
            )}
            <pre className="mono-code text-[12.5px] leading-6 overflow-x-auto p-4 text-violet-100/90 whitespace-pre">
              {crypto.solution}
            </pre>
            <div className="px-4 pb-3">
              <PyRunner code={crypto.solution} />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
