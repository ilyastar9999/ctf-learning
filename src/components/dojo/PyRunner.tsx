'use client';

import { useState } from 'react';
import { Play, Loader2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { runPython } from '@/lib/usePyodide';

/**
 * Кнопка «Запустить» над код-блоком: исполняет Python в браузере (Pyodide).
 * Без сети — честное сообщение вместо ошибки.
 */
export function PyRunner({ code }: { code: string }) {
  const [state, setState] = useState<'idle' | 'loading' | 'done'>('idle');
  const [out, setOut] = useState<{ ok: boolean; text: string } | null>(null);

  const run = async () => {
    setState('loading');
    setOut(null);
    try {
      const res = await runPython(code);
      setOut({ ok: res.ok, text: res.out });
    } catch (e) {
      setOut({
        ok: false,
        text:
          'Pyodide недоступен без сети. Код можно запустить локально: python3 → вставить блок.',
      });
    } finally {
      setState('done');
    }
  };

  return (
    <div className="flex flex-col">
      <div className="flex justify-end">
        <Button
          size="sm"
          variant="outline"
          onClick={run}
          disabled={state === 'loading'}
          className="gap-1.5 h-7 px-3 text-xs border-emerald-500/40 text-emerald-400 hover:bg-emerald-500/10 hover:text-emerald-300"
        >
          {state === 'loading' ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />
          ) : (
            <Play className="h-3.5 w-3.5" aria-hidden />
          )}
          {state === 'loading' ? 'Pyodide…' : 'Запустить'}
        </Button>
      </div>
      {out && (
        <pre
          className={`mono-code text-[12.5px] leading-6 mt-2 rounded-lg border px-4 py-3 overflow-x-auto whitespace-pre-wrap ${
            out.ok
              ? 'border-emerald-500/30 bg-emerald-500/5 text-emerald-200'
              : 'border-destructive/40 bg-destructive/5 text-red-300'
          }`}
        >
          {out.text}
        </pre>
      )}
    </div>
  );
}
