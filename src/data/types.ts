/**
 * Windows Dojo — типы данных платформы.
 * Все контентные файлы данных обязаны использовать эти интерфейсы.
 */

/** Один контентный блок главы (универсальный рендер). */
export type Block =
  | { type: 'p'; text: string }
  | { type: 'sub'; text: string }
  | { type: 'list'; items: string[]; ordered?: boolean }
  | { type: 'table'; head: string[]; rows: string[][] }
  | { type: 'code'; title?: string; lang?: string; code: string; runnable?: boolean }
  | { type: 'callout'; variant: 'info' | 'warn' | 'danger' | 'tip'; title?: string; text: string }
  | { type: 'cards'; items: { title: string; text: string }[] }
  | { type: 'image'; src: string; caption?: string };

/** Глава модуля. Инлайн-разметка в text: **жирный** и `code`. */
export interface Chapter {
  id: string;
  title: string;
  summary: string;
  blocks: Block[];
}

/** Обучающий модуль. */
export interface Module {
  id: string;
  title: string;
  tagline: string;
  icon: string;
  /** Категория для группировки в интерфейсе. */
  category: 'windows' | 'crypto' | 'reverse' | 'forensics' | 'pwn';
  chapters: Chapter[];
}

/** Подписи категорий (порядок важен — так они идут в сайдбаре). */
export const CATEGORY_LABELS: Record<Module['category'], string> = {
  windows: 'Windows и Active Directory',
  crypto: 'Криптография',
  reverse: 'Реверс-инжиниринг',
  forensics: 'Форензика',
  pwn: 'Pwn',
};

export const CATEGORY_ORDER: Module['category'][] = ['windows', 'crypto', 'reverse', 'pwn', 'forensics'];

/** Запись в каталоге журналов событий. */
export interface EventEntry {
  id: number;
  channel: string;
  name: string;
  meaning: string;
  attack?: string;
  detection?: string;
  mitre?: string[];
  severity: 'low' | 'medium' | 'high' | 'critical';
}

/** WinAPI / NT API карточка. */
export interface ApiEntry {
  name: string;
  dll: string;
  group: string;
  purpose: string;
  native?: string;
  abuse?: string;
}

/** Структура ядра / user-mode. */
export interface StructEntry {
  name: string;
  kind: string;
  desc: string;
  fields?: { name: string; desc: string }[];
  relevance?: string;
}

/** Форензик-артефакт. */
export interface ArtifactEntry {
  name: string;
  path: string;
  category: string;
  desc: string;
  analysis: string;
  tools?: string[];
}

/** Техника атаки в Active Directory + её детект. */
export interface AdTechnique {
  name: string;
  mitre: string;
  phase: string;
  desc: string;
  events: { id: number; channel: string; note: string }[];
  detection: string;
}

/** Инструмент каталога. */
export interface ToolEntry {
  name: string;
  category: string;
  desc: string;
  use: string;
  license: 'free' | 'paid' | 'freemium';
}

/** Вопрос теста. correct — индекс правильного варианта (0-based). */
export interface QuizQuestion {
  q: string;
  options: string[];
  correct: number;
  explain: string;
}

/** Флеш-карта. */
export interface Flashcard {
  term: string;
  def: string;
  group: string;
}

/** Практическое задание. */
export interface PracticeTask {
  id: string;
  moduleId: string;
  title: string;
  difficulty: 1 | 2 | 3;
  brief: string;
  steps: string[];
  tools: string[];
  check: string;
  /** Интерактивная крипто-задача (Pyodide): материал, подсказки, флаг, решение. */
  crypto?: {
    kind: 'warmup' | 'main';
    givenTitle: string;
    given: string;
    hints: string[];
    flag: string;
    solution: string;
    /** Идея атаки: почему это работает (рендерится перед кодом решения). */
    attackIdea?: string;
    starter?: string;
  };
  /** Задача-тренажёр с duckerz.ru (файлы в ico-prep/duckerz/files/<id>/). */
  duckerz?: {
    taskId: number;
    category: string;
    level: string;
    filesDir: string;
    skill: string;
    sd: string;
    flag?: string;
    open?: boolean;
  };
}

/** Стадия пути обучения. */
export interface RoadmapStage {
  id: string;
  title: string;
  goal: string;
  modules: string[];
  outcome: string;
}

/** Пункт глоссария. */
export interface GlossaryItem {
  term: string;
  def: string;
  group: string;
}

/** Правило Sigma: logsource — «продукт/канал», detection — суть условия выборки. */
export interface SigmaRule {
  id: string;
  title: string;
  category: string;
  logsource: string;
  mitre: string;
  level: 'low' | 'medium' | 'high' | 'critical';
  desc: string;
  detection: string;
  falsePos: string;
}

/** YARA-правило: strings/condition — каркас правила, notes — практика применения. */
export interface YaraRule {
  id: string;
  name: string;
  category: string;
  reliability: 'эвристическая' | 'средняя' | 'высокая';
  desc: string;
  strings: string;
  condition: string;
  notes: string;
}

/** Команда живого ответа / триажа. */
export interface CommandEntry {
  id: string;
  phase: string;
  title: string;
  shell: 'PowerShell' | 'CMD';
  cmd: string;
  desc: string;
  tip?: string;
}
