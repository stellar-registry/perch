#!/usr/bin/env node
// perch-manifest-view <manifest>
//
// The manifest's view, as JSON: every address derived from its hashes, as
// scripts/manifest-view.py prints it. The packaged fetch-infra-wasm.sh reads
// the manifest through it.
import { readFileSync } from 'node:fs';
import { deploymentView } from '../view.js';

const args = process.argv.slice(2);
const usage = 'usage: perch-manifest-view <manifest>';
if (args[0] === '--help' || args[0] === '-h') {
  console.log(usage);
  process.exit(0);
}
if (args.length !== 1) {
  console.error(usage);
  process.exit(2);
}
try {
  console.log(JSON.stringify(deploymentView(JSON.parse(readFileSync(args[0]!, 'utf8'))), null, 2));
} catch (e) {
  console.error(`error: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}
