'use client';

import { Menu, Moon, Search, Sun } from 'lucide-react';
import { useTheme } from 'next-themes';
import { Button } from '@/components/ui/button';
import { Sheet, SheetContent, SheetTrigger, SheetTitle } from '@/components/ui/sheet';
import { useDojoStore } from '@/lib/store';
import { totalChapters } from '@/lib/registry';
import { Sidebar } from './Sidebar';
import type { View } from '@/lib/views';

export function ProgressRing({ size = 34 }: { size?: number }) {
  const chaptersRead = useDojoStore((s) => s.chaptersRead.length);
  const pct = totalChapters === 0 ? 0 : Math.min(100, Math.round((chaptersRead / totalChapters) * 100));
  const r = (size - 6) / 2;
  const c = 2 * Math.PI * r;
  return (
    <div
      className="relative flex items-center justify-center"
      title={`Прочитано глав: ${chaptersRead}/${totalChapters} (${pct}%)`}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke="currentColor"
          strokeWidth="3"
          className="text-muted"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke="currentColor"
          strokeWidth="3"
          strokeDasharray={`${(c * pct) / 100} ${c}`}
          strokeLinecap="round"
          className="text-primary transition-all duration-500"
        />
      </svg>
      <span className="absolute text-[9px] font-semibold text-primary">{pct}</span>
    </div>
  );
}

function ThemeToggle() {
  const { setTheme, resolvedTheme } = useTheme();
  return (
    <Button
      variant="ghost"
      size="icon"
      className="h-9 w-9"
      aria-label="Переключить тему"
      onClick={() => setTheme(resolvedTheme === 'dark' ? 'light' : 'dark')}
    >
      <Sun className="h-4 w-4 hidden dark:block" />
      <Moon className="h-4 w-4 dark:hidden" />
    </Button>
  );
}

export function Header({
  view,
  onNavigate,
  onOpenSearch,
}: {
  view: View;
  onNavigate: (v: View) => void;
  onOpenSearch: () => void;
}) {
  return (
    <header className="sticky top-0 z-40 border-b border-border bg-background/85 backdrop-blur supports-[backdrop-filter]:bg-background/75">
      <div className="flex h-14 items-center gap-3 px-4 md:px-6">
        {/* Мобильное меню */}
        <Sheet>
          <SheetTrigger asChild>
            <Button variant="ghost" size="icon" className="h-9 w-9 md:hidden" aria-label="Открыть меню">
              <Menu className="h-5 w-5" />
            </Button>
          </SheetTrigger>
          <SheetContent side="left" className="w-72 p-0 bg-sidebar">
            <SheetTitle className="sr-only">Навигация</SheetTitle>
            <Sidebar view={view} onNavigate={onNavigate} />
          </SheetContent>
        </Sheet>

        <button
          className="flex items-center gap-2.5 group"
          onClick={() => onNavigate({ kind: 'home' })}
        >
          <div className="h-8 w-8 rounded-lg bg-primary/15 border border-primary/40 flex items-center justify-center">
            <span className="mono-code text-primary font-bold text-sm group-hover:scale-110 transition-transform">
              と
            </span>
          </div>
          <div className="text-left">
            <p className="text-sm font-bold leading-tight dojo-glow text-primary">
              CTF Learning Club
            </p>
            <p className="text-[10px] text-muted-foreground leading-tight">
              Pwn · Reverse · Crypto · Forensics
            </p>
          </div>
        </button>

        <div className="flex-1" />

        <Button
          variant="outline"
          size="sm"
          className="h-9 gap-2 text-muted-foreground md:w-64 justify-start"
          onClick={onOpenSearch}
          aria-label="Глобальный поиск"
        >
          <Search className="h-4 w-4" />
          <span className="hidden md:inline">Поиск по клубу…</span>
          <kbd className="mono-code ml-auto hidden md:inline-flex h-5 items-center rounded border border-border bg-muted px-1.5 text-[10px] text-muted-foreground">
            Ctrl K
          </kbd>
        </Button>

        <ProgressRing />
        <ThemeToggle />
      </div>
    </header>
  );
}
