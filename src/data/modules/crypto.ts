/**
 * Crypto Dojo — сборка модулей категории «Криптография» (c01..c08).
 * Теория: формат/глубина — как в Windows-модулях; код с runnable=true
 * исполняется в браузере через Pyodide (src/lib/usePyodide.ts).
 */
import type { Module } from '@/data/types';
import { c01 } from './c01';
import { c02 } from './c02';
import { c03 } from './c03';
import { c04 } from './c04';
import { c05 } from './c05';
import { c06 } from './c06';
import { c07 } from './c07';
import { c08 } from './c08';

export const cryptoModules: Module[] = [c01, c02, c03, c04, c05, c06, c07, c08];
