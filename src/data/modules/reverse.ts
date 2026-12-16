/**
 * Crypto/RE Dojo — сборка модулей «Реверс» (r01..r07).
 * Источник: ico-prep/duckerz/methodichka-reverse.md (соседний чат) + лабы.
 */
import type { Module } from '@/data/types';
import { r01 } from './r01';
import { r02 } from './r02';
import { r03 } from './r03';
import { r04 } from './r04';
import { r05 } from './r05';
import { r06 } from './r06';
import { r07 } from './r07';

export const reverseModules: Module[] = [r01, r02, r03, r04, r05, r06, r07];
