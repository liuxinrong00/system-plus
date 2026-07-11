import { createHash } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const root = join(import.meta.dirname, '..', 'dist');
const manifest = JSON.parse(await readFile(join(root, 'manifest.json'), 'utf8'));
for (const [file, expected] of Object.entries(manifest)) {
  const path = join(root, file);
  if (!(await stat(path)).isFile()) throw new Error(`Missing build file: ${file}`);
  const actual = createHash('sha256').update(await readFile(path)).digest('hex');
  if (actual !== expected) throw new Error(`Build manifest mismatch: ${file}`);
}
await import(pathToFileURL(join(root, 'src', 'main.mjs')).href);
console.log(`Verified ${Object.keys(manifest).length} release files.`);
