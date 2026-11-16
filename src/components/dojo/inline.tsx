'use client';

import React from 'react';

/**
 * Мини-рендер инлайн-разметки: **жирный** и `код`.
 */
export function renderInline(text: string): React.ReactNode {
  const parts: React.ReactNode[] = [];
  // Сплит по **...** и `...`
  const regex = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  const chunks = text.split(regex);
  let key = 0;
  for (const chunk of chunks) {
    if (!chunk) continue;
    if (chunk.startsWith('**') && chunk.endsWith('**')) {
      parts.push(
        React.createElement(
          'strong',
          { key: key++, className: 'font-semibold text-foreground' },
          chunk.slice(2, -2),
        ),
      );
    } else if (chunk.startsWith('`') && chunk.endsWith('`')) {
      parts.push(
        React.createElement(
          'code',
          {
            key: key++,
            className:
              'mono-code px-1.5 py-0.5 mx-0.5 rounded-md bg-muted text-[0.85em] text-accent-foreground border border-border/60',
          },
          chunk.slice(1, -1),
        ),
      );
    } else {
      parts.push(React.createElement('span', { key: key++ }, chunk));
    }
  }
  return parts;
}
