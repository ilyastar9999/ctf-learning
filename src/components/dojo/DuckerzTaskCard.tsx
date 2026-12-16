'use client';

import { useState } from 'react';
import {
  Check,
  Copy,
  FolderOpen,
  HelpCircle,
  Lock,
  Unlock,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { renderInline } from './inline';
import type { PracticeTask } from '@/data/types';

/**
 * Карточка тренажёрной задачи duckerz.ru: файлы, навык, глава методички,
 * чекер флага (для решённых) или плашка «открытая» (для нерешённых).
 */
export function DuckerzTaskCard({
  task,
  done,
  onToggle,
}: {
  task: PracticeTask;
  done: boolean;
  onToggle: () => void;
}) {
  const dz = task.duckerz!;
  const [flag, setFlag] = useState('');
  const [status, setStatus] = useState<'none' | 'ok' | 'bad'>('none');
  const [copied, setCopied] = useState<string | null>(null);

  const submit = () => {
    const ok = !!dz.flag && flag.trim() === dz.flag;
    setStatus(ok ? 'ok' : 'bad');
    if (ok && !done) onToggle();
  };

  const copy = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(id);
      setTimeout(() => setCopied(null), 1500);
    } catch {
      /* clipboard недоступен */
    }
  };

  const isOpen = !!dz.open;
  const levelCls: Record<string, string> = {
    easy: 'border-emerald-500/50 text-emerald-400',
    medium: 'border-amber-500/50 text-amber-400',
    hard: 'border-rose-500/50 text-rose-400',
  };

  return (
    <div
      className={`rounded-xl border p-4 md:p-5 transition-colors ${
        done
          ? 'border-emerald-500/50 bg-emerald-500/5'
          : isOpen
            ? 'border-dashed border-amber-600/40 bg-amber-500/5'
            : 'border-border bg-card'
      }`}
    >
      <div className="flex flex-wrap items-center gap-2">
        {isOpen ? (
          <HelpCircle className="h-4 w-4 text-amber-500" aria-label="Задача не решена" />
        ) : (
          <Checkbox
            id={`task-${task.id}`}
            checked={done}
            onCheckedChange={onToggle}
            aria-label={`Отметить задачу: ${task.title}`}
            className="mt-0.5"
          />
        )}
        <label
          htmlFor={`task-${task.id}`}
          className="font-semibold text-sm cursor-pointer flex items-center gap-2"
        >
          {task.title}
          {isOpen && <Lock className="h-3.5 w-3.5 text-amber-500" aria-hidden />}
        </label>
        <Badge
          variant="outline"
          className={`text-[10px] px-1.5 py-0 ${levelCls[dz.level] ?? ''}`}
        >
          {dz.level}
        </Badge>
        <Badge variant="secondary" className="text-[10px] px-1.5 py-0">
          {dz.category}
        </Badge>
        <Badge variant="outline" className="text-[10px] px-1.5 py-0 text-muted-foreground">
          {dz.sd}
        </Badge>
      </div>

      <p className="text-sm text-muted-foreground mt-2 leading-6">
        {renderInline(task.brief)}
      </p>

      {/* навык + файлы */}
      <div className="mt-3 rounded-lg border border-border/60 bg-muted/20 px-3 py-2.5 space-y-1.5">
        <p className="text-[13px] leading-6">
          <span className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mr-2">
            Навык
          </span>
          {renderInline(dz.skill)}
        </p>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mr-1">
            Файлы
          </span>
          <code className="text-[11px] text-primary">{dz.filesDir}</code>
          <button
            onClick={() => copy(dz.filesDir, 'dir')}
            className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground"
            aria-label="Скопировать путь к файлам"
          >
            {copied === 'dir' ? (
              <>
                <Check className="h-3 w-3" aria-hidden /> ок
              </>
            ) : (
              <Copy className="h-3 w-3" aria-hidden />
            )}
          </button>
          {task.tools.length > 0 && (
            <span className="text-[11px] text-muted-foreground flex items-center gap-1">
              <FolderOpen className="h-3 w-3" aria-hidden />
              {task.tools.join(', ')}
            </span>
          )}
        </div>
      </div>

      {/* флаг */}
      {isOpen ? (
        <p className="mt-3 text-sm rounded-lg border border-amber-600/40 bg-amber-500/10 px-3 py-2 text-amber-200 leading-6">
          <span className="font-semibold">Открытая задача: </span>
          флага нет — реши сам и сабмить на duckerz.ru (наработки в
          <code className="mx-1 text-[12px]">solves/</code> и главах методички).
        </p>
      ) : (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Input
            value={flag}
            onChange={(e) => {
              setFlag(e.target.value);
              setStatus('none');
            }}
            onKeyDown={(e) => e.key === 'Enter' && submit()}
            placeholder="DUCKERZ{...}"
            className={`mono-code h-9 max-w-sm text-[13px] ${
              status === 'ok'
                ? 'border-emerald-500/60 focus-visible:ring-emerald-500/40'
                : status === 'bad'
                  ? 'border-destructive/60 focus-visible:ring-destructive/40'
                  : ''
            }`}
            aria-label="Ввод флага duckerz"
          />
          <Button size="sm" onClick={submit} className="h-9 gap-1.5">
            <Unlock className="h-3.5 w-3.5" aria-hidden />
            Проверить
          </Button>
          {status === 'ok' && (
            <span className="text-xs text-emerald-400 flex items-center gap-1">
              <Check className="h-3.5 w-3.5" aria-hidden /> верно — сабмить на duckerz.ru
            </span>
          )}
          {status === 'bad' && (
            <span className="text-xs text-red-400">не тот флаг</span>
          )}
        </div>
      )}
    </div>
  );
}
