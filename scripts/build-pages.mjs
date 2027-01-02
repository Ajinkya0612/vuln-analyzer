import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const webDir = path.join(rootDir, 'web');
const outDir = path.join(rootDir, 'dist-pages');
const rulesOut = path.join(outDir, 'rules');

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(rulesOut, { recursive: true });

// Copy static web assets
for (const entry of fs.readdirSync(webDir)) {
  fs.copyFileSync(path.join(webDir, entry), path.join(outDir, entry));
}

// Reuse core rules as single source of truth (.js extension guarantees JS MIME type on all static hosts)
fs.copyFileSync(
  path.join(rootDir, 'src', 'engines', 'sast-rules.mjs'),
  path.join(rulesOut, 'sast-rules.js'),
);
fs.copyFileSync(
  path.join(rootDir, 'src', 'engines', 'sca-advisories.mjs'),
  path.join(rulesOut, 'sca-advisories.js'),
);
fs.copyFileSync(
  path.join(rootDir, 'src', 'engines', 'cyberflow-rules.mjs'),
  path.join(rulesOut, 'cyberflow-rules.js'),
);
fs.copyFileSync(
  path.join(rootDir, 'src', 'engines', 'ubuntu-rules.mjs'),
  path.join(rulesOut, 'ubuntu-rules.js'),
);

// Prevent Jekyll processing on GitHub Pages
fs.writeFileSync(path.join(outDir, '.nojekyll'), '', 'utf8');

console.log(`Built GitHub Pages bundle at ${outDir}`);
