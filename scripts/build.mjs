import { mkdir, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { dirname, join, relative, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..');
const DIST = join(ROOT, 'dist');
const INCLUDE = ['src', 'ops', 'package.json'];
const EXCLUDE = new Set(['tests', '.runtime', '.git', 'node_modules', '.trellis', '.agents', '.codex', '.pi']);

async function files(path) {
  const info = await stat(path);
  if (info.isFile()) return [path];
  const out = [];
  for (const entry of await readdir(path, { withFileTypes: true })) {
    if (EXCLUDE.has(entry.name)) continue;
    out.push(...await files(join(path, entry.name)));
  }
  return out;
}

await rm(DIST, { recursive: true, force: true });
for (const item of INCLUDE) {
  const source = join(ROOT, item);
  try {
    for (const file of await files(source)) {
      const destination = join(DIST, relative(ROOT, file));
      await mkdir(dirname(destination), { recursive: true });
      await writeFile(destination, await readFile(file));
    }
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
}
const manifest = {};
for (const file of (await files(DIST)).sort()) {
  const rel = relative(DIST, file).replaceAll('\\', '/');
  manifest[rel] = createHash('sha256').update(await readFile(file)).digest('hex');
}
await writeFile(join(DIST, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o444 });
console.log(`Built ${Object.keys(manifest).length} release files.`);
