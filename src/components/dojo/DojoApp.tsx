'use client';

import { useEffect, useState } from 'react';
import { Header } from './Header';
import { Sidebar } from './Sidebar';
import { HomeView } from './HomeView';
import { RoadmapView } from './RoadmapView';
import { ModuleView } from './ModuleView';
import { ExplorerView } from './ExplorerView';
import { TrainingView } from './TrainingView';
import { SearchDialog } from './SearchDialog';
import type { View } from '@/lib/views';

export function DojoApp() {
  const [view, setView] = useState<View>({ kind: 'home' });
  const [searchOpen, setSearchOpen] = useState(false);

  const navigate = (v: View) => setView(v);

  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [view]);

  return (
    <div className="min-h-screen flex flex-col">
      <Header view={view} onNavigate={navigate} onOpenSearch={() => setSearchOpen(true)} />

      <div className="flex flex-1">
        <aside className="hidden md:block w-64 shrink-0 border-r border-border bg-sidebar sticky top-14 h-[calc(100vh-3.5rem)] overflow-y-auto">
          <Sidebar view={view} onNavigate={navigate} />
        </aside>

        <main className="flex-1 min-w-0 flex flex-col">
          <div className="mx-auto max-w-6xl w-full px-4 md:px-6 py-6 md:py-8">
            {view.kind === 'home' && <HomeView onNavigate={navigate} />}
            {view.kind === 'roadmap' && <RoadmapView onNavigate={navigate} />}
            {view.kind === 'module' && (
              <ModuleView
                moduleId={view.moduleId}
                tab={view.tab}
                chapterId={view.chapterId}
                onNavigate={navigate}
              />
            )}
            {view.kind === 'explorer' && (
              <ExplorerView
                tab={view.tab}
                focusEventId={view.focusEventId}
                onNavigate={navigate}
              />
            )}
            {view.kind === 'training' && (
              <TrainingView tab={view.tab ?? 'quiz'} onNavigate={navigate} />
            )}
          </div>

          <footer className="mt-auto border-t border-border">
            <div className="mx-auto max-w-6xl px-4 md:px-6 py-4 flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <p>
                CTF Learning Club — тренировочная платформа: Windows &amp; AD, криптография, реверс, форензика.
              </p>
              <p>
                Только для легального обучения и авторизованных расследований.
              </p>
            </div>
          </footer>
        </main>
      </div>

      <SearchDialog
        open={searchOpen}
        onOpenChange={setSearchOpen}
        onNavigate={navigate}
      />
    </div>
  );
}
