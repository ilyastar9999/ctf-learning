export type ExplorerTab =
  | 'events'
  | 'apis'
  | 'structures'
  | 'artifacts'
  | 'ad'
  | 'tools'
  | 'glossary';

export type View =
  | { kind: 'home' }
  | { kind: 'roadmap' }
  | {
      kind: 'module';
      moduleId: string;
      tab?: 'learn' | 'quiz' | 'tasks';
      chapterId?: string;
    }
  | { kind: 'explorer'; tab: ExplorerTab; focusEventId?: number }
  | { kind: 'training'; tab?: 'quiz' | 'flashcards' | 'tasks' };

export type Severity = 'low' | 'medium' | 'high' | 'critical';
