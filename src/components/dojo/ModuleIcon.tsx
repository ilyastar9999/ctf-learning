'use client';

import {
  Cpu,
  Terminal,
  Package,
  Bug,
  ScrollText,
  Radar,
  FolderSearch,
  BrainCircuit,
  Network,
  Swords,
  ClipboardList,
  Hammer,
  Microscope,
  ScanEye,
  Fingerprint,
  SquareTerminal,
  FileStack,
  Binary,
  Crosshair,
  Shield,
  Layers,
  Bomb,
  Boxes,
  LucideIcon,
} from 'lucide-react';

const MAP: Record<string, LucideIcon> = {
  Cpu,
  Terminal,
  Package,
  Bug,
  ScrollText,
  Radar,
  FolderSearch,
  BrainCircuit,
  Network,
  Swords,
  ClipboardList,
  Hammer,
  Microscope,
  ScanEye,
  Fingerprint,
  SquareTerminal,
  FileStack,
  Binary,
  Crosshair,
  Shield,
  Layers,
  Bomb,
  Boxes,
};

export function ModuleIcon({ name, className }: { name: string; className?: string }) {
  const Icon = MAP[name] ?? Cpu;
  return <Icon className={className} />;
}
