'use client';

/**
 * Pyodide — ленивая загрузка интерпретатора Python в браузер (CDN).
 * Возврат Promise-singleton: параллельные вызовы не плодят загрузок.
 */

type PyodideApi = {
  runPythonAsync: (code: string) => Promise<unknown>;
  setStdout: (opts: { batched: (s: string) => void }) => void;
  setStderr: (opts: { batched: (s: string) => void }) => void;
};

declare global {
  interface Window {
    loadPyodide?: (opts: { indexURL: string }) => Promise<PyodideApi>;
    __pyodidePromise?: Promise<PyodideApi>;
  }
}

const PYODIDE_VERSION = '0.26.2';
const CDN = `https://cdn.jsdelivr.net/pyodide/v${PYODIDE_VERSION}/full/`;

export function loadPyodideOnce(): Promise<PyodideApi> {
  if (typeof window === 'undefined') {
    return Promise.reject(new Error('SSR: Pyodide недоступен'));
  }
  if (window.__pyodidePromise) return window.__pyodidePromise;

  window.__pyodidePromise = new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = `${CDN}pyodide.js`;
    script.onload = () => {
      if (!window.loadPyodide) {
        reject(new Error('loadPyodide не появился после загрузки CDN'));
        return;
      }
      window
        .loadPyodide({ indexURL: CDN })
        .then(resolve)
        .catch(reject);
    };
    script.onerror = () =>
      reject(new Error('CDN недоступен'));
    document.head.appendChild(script);
  });
  return window.__pyodidePromise;
}

/** Запуск кода, сбор stdout/stderr и результата. */
export async function runPython(
  code: string,
): Promise<{ ok: boolean; out: string }> {
  let out = '';
  const py = await loadPyodideOnce();
  py.setStdout({ batched: (s) => (out += s + '\n') });
  py.setStderr({ batched: (s) => (out += s + '\n') });
  try {
    const val = await py.runPythonAsync(code);
    if (val !== undefined && val !== null) out += '\n⇒ ' + String(val);
    return { ok: true, out: out || '(нет вывода)' };
  } catch (e) {
    return { ok: false, out: String(e).split('\n').slice(-4).join('\n') };
  }
}
