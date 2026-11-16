'use client';

import { create } from 'zustand';
import { persist } from 'zustand/middleware';

interface QuizScore {
  best: number;
  total: number;
  attempts: number;
}

interface DojoState {
  chaptersRead: string[];
  quizScores: Record<string, QuizScore>;
  tasksDone: string[];
  flashKnown: string[];
  toggleChapter: (id: string) => void;
  setQuizResult: (moduleId: string, score: number, total: number) => void;
  toggleTask: (id: string) => void;
  toggleFlash: (id: string) => void;
  resetProgress: () => void;
}

export const useDojoStore = create<DojoState>()(
  persist(
    (set) => ({
      chaptersRead: [],
      quizScores: {},
      tasksDone: [],
      flashKnown: [],
      toggleChapter: (id) =>
        set((s) => ({
          chaptersRead: s.chaptersRead.includes(id)
            ? s.chaptersRead.filter((c) => c !== id)
            : [...s.chaptersRead, id],
        })),
      setQuizResult: (moduleId, score, total) =>
        set((s) => {
          const prev = s.quizScores[moduleId];
          const better = !prev || score > prev.best;
          return {
            quizScores: {
              ...s.quizScores,
              [moduleId]: {
                best: better ? score : prev.best,
                total,
                attempts: (prev?.attempts ?? 0) + 1,
              },
            },
          };
        }),
      toggleTask: (id) =>
        set((s) => ({
          tasksDone: s.tasksDone.includes(id)
            ? s.tasksDone.filter((t) => t !== id)
            : [...s.tasksDone, id],
        })),
      toggleFlash: (id) =>
        set((s) => ({
          flashKnown: s.flashKnown.includes(id)
            ? s.flashKnown.filter((t) => t !== id)
            : [...s.flashKnown, id],
        })),
      resetProgress: () =>
        set({ chaptersRead: [], quizScores: {}, tasksDone: [], flashKnown: [] }),
    }),
    { name: 'windows-dojo-progress' },
  ),
);
