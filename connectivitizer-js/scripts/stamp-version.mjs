// Writes the version of package.json into the compiled dist/core/version.js, so that the library announces the version
// it was released as (the release pipeline sets it with `npm version`) and no copy of it in the sources can drift.
import { readFileSync, writeFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const { version } = JSON.parse(readFileSync(new URL('package.json', root), 'utf8'));
const file = new URL('dist/core/version.js', root);
const text = readFileSync(file, 'utf8');
const stamped = text.replace(/SDK_VERSION = (['"])[^'"]*\1/, (_match, quote) => `SDK_VERSION = ${quote}${version}${quote}`);
if (!stamped.includes(`SDK_VERSION = '${version}'`) && !stamped.includes(`SDK_VERSION = "${version}"`)) {
  throw new Error('Could not set the version in dist/core/version.js.');
}
writeFileSync(file, stamped);
console.log(`SDK_VERSION ${version}`);
