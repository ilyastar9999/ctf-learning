import type { Module, QuizQuestion } from '@/data/types';
import { modules } from '@/data/modules';
import { events } from '@/data/events';
import { apis } from '@/data/apis';
import { structures } from '@/data/structures';
import { artifacts } from '@/data/artifacts';
import { adtechniques } from '@/data/adtechniques';
import { tools } from '@/data/tools';
import { glossary } from '@/data/glossary';
import { flashcards } from '@/data/flashcards';
import { tasks as winTasks } from '@/data/tasks';
import { cryptoTasks } from '@/data/crypto-tasks';
import { cryptoExtraTasks } from '@/data/crypto-tasks-extra';
import { elgamalTasks } from '@/data/elgamal-tasks';
import { duckerzTasks } from '@/data/duckerz-tasks';
import { extraPracticeTasks } from '@/data/practice-extra';
import { quizzes as winQuizzes } from '@/data/quizzes';
import { cryptoQuizzes } from '@/data/crypto-quizzes';
import { reverseQuizzes } from '@/data/reverse-quizzes';
import { pwnQuizzes } from '@/data/pwn-quizzes';
import { roadmap } from '@/data/roadmap';

/** Все задания: Windows-практики + крипто-задачи (warmup + main + extra). */
const tasks = [...winTasks, ...cryptoTasks, ...cryptoExtraTasks, ...elgamalTasks, ...duckerzTasks, ...extraPracticeTasks];
/** Все тесты: m-модули + c-модули + r-модули + p-модули. */
const quizzes: Record<string, QuizQuestion[]> = {
  ...winQuizzes,
  ...cryptoQuizzes,
  ...reverseQuizzes,
  ...pwnQuizzes,
};

export {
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
};

export const moduleById = (id: string): Module | undefined =>
  modules.find((m) => m.id === id);

export const totalChapters = modules.reduce((acc, m) => acc + m.chapters.length, 0);

export const quizQuestionCount = Object.values(quizzes).reduce(
  (acc, arr) => acc + arr.length,
  0,
);

export const eventChannels = Array.from(new Set(events.map((e) => e.channel))).sort();

export const apiGroups = Array.from(new Set(apis.map((a) => a.group))).sort();

export const artifactCategories = Array.from(
  new Set(artifacts.map((a) => a.category)),
).sort();

export const toolCategories = Array.from(new Set(tools.map((t) => t.category))).sort();

export const glossaryGroups = Array.from(new Set(glossary.map((g) => g.group))).sort();

export const flashcardGroups = Array.from(new Set(flashcards.map((f) => f.group))).sort();

export const adPhases = Array.from(new Set(adtechniques.map((a) => a.phase)));
