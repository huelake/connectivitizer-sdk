// Writes the version of package.json into the compiled build/version.js, so that the package announces the version it
// was released as (the release pipeline sets it with `npm version`) and no copy of it in the sources can drift.
import { readFileSync, writeFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const { version } = JSON.parse(readFileSync(new URL('package.json', root), 'utf8'));
const file = new URL('build/version.js', root);
const text = readFileSync(file, 'utf8');
const stamped = text.replace(/PACKAGE_VERSION = (['"])[^'"]*\1/, (_match, quote) => `PACKAGE_VERSION = ${quote}${version}${quote}`);
if (!stamped.includes(`PACKAGE_VERSION = '${version}'`) && !stamped.includes(`PACKAGE_VERSION = "${version}"`)) {
  throw new Error('Could not set the version in build/version.js.');
}
writeFileSync(file, stamped);
console.log(`PACKAGE_VERSION ${version}`);
