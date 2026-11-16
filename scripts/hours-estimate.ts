// Оценка объёма платформы Windows Dojo в учебных часах
import { modules } from '../src/data/modules';
import { events } from '../src/data/events';
import { apis } from '../src/data/apis';
import { structures } from '../src/data/structures';
import { artifacts } from '../src/data/artifacts';
import { adtechniques } from '../src/data/adtechniques';
import { tools } from '../src/data/tools';
import { glossary } from '../src/data/glossary';
import { flashcards } from '../src/data/flashcards';
import { quizzes } from '../src/data/quizzes';
import { tasks } from '../src/data/tasks';

const words = (s: unknown): number =>
  typeof s === 'string' ? s.trim().split(/\s+/).filter(Boolean).length : 0;

let theoryWords = 0;
let chapterCount = 0;
let blocksWithCode = 0;
let blocksWithTable = 0;

for (const m of modules) {
  for (const ch of m.chapters) {
    chapterCount++;
    for (const b of ch.blocks) {
      if ('text' in b) theoryWords += words(b.text);
      if ('items' in b) for (const it of b.items) theoryWords += words(it);
      if ('rows' in b) for (const r of b.rows) theoryWords += r.map(String).map(words).reduce((a, c) => a + c, 0) * 0.6;
      if ('columns' in b) for (const c of b.columns) theoryWords += words(c);
      if (b.type === 'code' || b.type === 'commands') blocksWithCode++;
      if (b.type === 'table' || b.type === 'compare') blocksWithTable++;
    }
    if (ch.summary) theoryWords += words(ch.summary);
  }
}

// Справочники (прода-читалка: ~45% глубина чтения)
const refWords =
  events.reduce((a, e) => a + words(e.name + e.meaning + (e.attack ?? '') + (e.detection ?? '') + (e.mitre ?? []).join(' ')), 0) +
  apis.reduce((a, x) => a + words(x.name + x.purpose + (x.native ?? '') + (x.abuse ?? '')), 0) +
  structures.reduce((a, x) => a + words(x.name + x.desc + (x.fields ?? []).map(f => f.name + ' ' + f.desc).join(' ') + (x.relevance ?? '')), 0) +
  artifacts.reduce((a, x) => a + words(x.name + x.desc + x.analysis), 0) +
  adtechniques.reduce((a, x) => a + words(x.name + x.desc + x.detection + x.events.map(ev => ev.note).join(' ')), 0) +
  tools.reduce((a, x) => a + words(x.name + x.desc + x.use), 0) +
  glossary.reduce((a, x) => a + words(x.term + x.definition), 0);

// Тесты: ~75 сек на вопрос (прочитать, подумать, прочитать разбор)
const allQuizQs: QuizQuestion[] = Object.values(quizzes).flat();
const quizTimeMin = allQuizQs.reduce((a, q) => a + words(q.q + q.options.join(' ') + q.explain), 0) / 100 * 0.9 + allQuizQs.length * 0.35;
const quizCount = allQuizQs.length;

// Практика: время зависит от сложности (1=~20 мин, 2=~45 мин, 3=~90 мин)
const taskMins = [0, 20, 45, 90];
const practiceTimeMin = tasks.reduce((a, t) => a + taskMins[t.difficulty], 0);

// Флеш-карты: 72 карты * ~20 сек/повтор * 3 повторения
const flashTimeMin = flashcards.length * 0.33 * 3;

const readSpeed = 110; // слов/мин для технического русского текста
const theoryMin = theoryWords / readSpeed;
const refMin = refWords / readSpeed * 0.5; // справочники читают выборочно

const totalMin = theoryMin + refMin + quizTimeMin + practiceTimeMin + flashTimeMin;

console.log('=== Windows Dojo: оценка объёма ===');
console.log(`Глав: ${chapterCount}`);
console.log(`Слов теории: ${theoryWords} (~${Math.round(theoryWords / readSpeed / 60)} ч чистого чтения)`);
console.log(`Блоков кода/команд: ${blocksWithCode}, таблиц: ${blocksWithTable}`);
console.log(`Слов в справочниках: ${refWords} (~${Math.round(refMin / 60)} ч выборочного чтения)`);
console.log(`Тесты: ${quizCount} вопросов (~${Math.round(quizTimeMin)} мин)`);
console.log(`Практика: ${tasks.length} задач (по сложности) = ${Math.round(practiceTimeMin / 60)} ч`);
console.log(`Флеш-карты: ${flashcards.length} карт (~${Math.round(flashTimeMin)} мин)`);
console.log('---');
console.log(`Чистое время (без лаб-практики): ${Math.round((totalMin - practiceTimeMin) / 60)} ч`);
console.log(`Полный курс с практикой: ${Math.round(totalMin / 60)} ч`);

// По стадиям
const stageModules: Record<string, string[]> = {
  'stage-1': ['m01'], 'stage-2': ['m02', 'm03'], 'stage-3': ['m04'],
  'stage-4': ['m05', 'm06'], 'stage-5': ['m07', 'm08', 'm11'],
  'stage-6': ['m09', 'm10'], 'stage-7': ['m12'],
};
console.log('\n=== По стадиям ===');
for (const [stage, mods] of Object.entries(stageModules)) {
  let w = 0, chs = 0;
  for (const id of mods) {
    const m = modules.find(x => x.id === id)!;
    for (const ch of m.chapters) {
      chs++;
      for (const b of ch.blocks) {
        if ('text' in b) w += words(b.text);
        if ('items' in b) for (const it of b.items) w += words(it);
      }
      if (ch.summary) w += words(ch.summary);
    }
  }
  const stageTasks = tasks.filter(t => mods.includes(t.moduleId));
  const stageQuizCount = mods.reduce((a, id) => a + (quizzes[id]?.length ?? 0), 0);
  const h = w / readSpeed / 60 + stageQuizCount * 0.55 + stageTasks.reduce((a, t) => a + taskMins[t.difficulty], 0) / 60 + refWords / readSpeed / 60 * 0.5 / 7;
  console.log(`${stage}: ${chs} глав, ${stageTasks.length} практ., ~${Math.round(h)} ч`);
}
