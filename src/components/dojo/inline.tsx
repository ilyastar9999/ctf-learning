'use client';

import React from 'react';
import katex from 'katex';
import 'katex/dist/katex.min.css';

/** Рендер LaTeX-формулы (inline или display). */
function Math({ tex, display }: { tex: string; display?: boolean }) {
  let html: string;
  try {
    html = katex.renderToString(tex, {
      displayMode: !!display,
      throwOnError: false,
      output: 'html',
      strict: false,
    });
  } catch {
    html = `<code>${tex}</code>`;
  }
  return <span dangerouslySetInnerHTML={{ __html: html }} />;
}

/**
 * Мини-рендер инлайн-разметки: **жирный**, `код`, LaTeX ($...$ / $$...$$).
 * Порядок: backticks/жирный режутся первыми — `$`-имена внутри кода
 * ($FN, $MFT, $env:TEMP) формулой не становятся. Формулы — в оставшемся тексте.
 */
export function renderInline(text: string): React.ReactNode {
  const parts: React.ReactNode[] = [];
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
          renderInline(chunk.slice(2, -2)),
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
      parts.push(...renderFormulas(chunk, key));
      key += 100;
    }
  }
  return parts;
}

function renderFormulas(text: string, keyBase: number): React.ReactNode[] {
  const parts: React.ReactNode[] = [];
  const regex = /(\$\$[^$]+\$\$|\$[^$\n]+\$)/g;
  const chunks = text.split(regex);
  let key = keyBase;
  for (const chunk of chunks) {
    if (!chunk) continue;
    if (chunk.startsWith('$$') && chunk.endsWith('$$')) {
      parts.push(<Math key={key++} tex={chunk.slice(2, -2)} display />);
    } else if (chunk.startsWith('$') && chunk.endsWith('$') && chunk.length > 2) {
      parts.push(<Math key={key++} tex={chunk.slice(1, -1)} />);
    } else {
      parts.push(React.createElement('span', { key: key++ }, chunk));
    }
  }
  return parts;
}
