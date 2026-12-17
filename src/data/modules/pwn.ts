/**
 * Pwn Dojo — сборка модулей категории «Pwn» (p01..p09).
 * Материал: разборы pwn-сезона spbctf.ru (175 задач, 101 флаг);
 * полные уроки — ico-prep/pwn-course/, артефакты и эксплойты —
 * ico-prep/spbctf-pwn-20261217/ (files/, solutions/).
 */
import type { Module } from '@/data/types';
import { p01 } from './p01';
import { p02 } from './p02';
import { p03 } from './p03';
import { p04 } from './p04';
import { p05 } from './p05';
import { p06 } from './p06';
import { p07 } from './p07';
import { p08 } from './p08';
import { p09 } from './p09';

export const pwnModules: Module[] = [p01, p02, p03, p04, p05, p06, p07, p08, p09];
