import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

describe('the package', () => {
  // Used by any app, in Node and in a browser: it imports nothing but itself (libsodium is the app's), and names no app.
  it('imports nothing of an app, nor of Node', () => {
    const dir = path.join(import.meta.dirname, '..');
    const sources = fs.readdirSync(dir).filter(f => /\.ts$/.test(f)).map(f => [f, fs.readFileSync(path.join(dir, f), 'utf8')] as const);
    const imports = sources.flatMap(([f, src]) => [...src.matchAll(/from '([^']+)'|import\('([^']+)'\)/g)].map(m => [f, m[1] ?? m[2]!] as const));
    expect(imports.filter(([, m]) => !m.startsWith('./'))).toEqual([]);
    // Each written with its extension, so the build runs as it is in Node as well as in a bundler.
    expect(imports.filter(([, m]) => !m.endsWith('.js'))).toEqual([]);
    expect(sources.filter(([, src]) => /\bBuffer\.|\bprocess\.|mesiodens/.test(src)).map(([f]) => f)).toEqual([]);
  });
});
