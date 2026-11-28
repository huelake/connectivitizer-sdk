// The version of this package. The build (scripts/stamp-version.mjs, run by `npm run build`) writes the version of
// package.json - which the release pipeline sets - into the compiled file, so the value here is only what tests see.
export const SDK_VERSION: string = '1.0.0-dev';

/** The revision of the wire protocol (docs/protocol) this library implements. */
export const PROTOCOL_REVISION = 1;
