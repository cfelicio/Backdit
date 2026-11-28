#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

function checksums(directory, names) {
  if (names.length === 0) throw new Error('No release artifacts found');
  const lines = names.sort().map((name) => {
    if (path.basename(name) !== name || /[\r\n\\]/.test(name)) throw new Error(`Unsafe artifact name: ${name}`);
    const bytes = fs.readFileSync(path.join(directory, name));
    return `${createHash('sha256').update(bytes).digest('hex')}  ${name}\n`;
  });
  fs.writeFileSync(path.join(directory, 'SHA256SUMS'), lines.join(''));
  console.log(`SHA256SUMS: ${names.length} artifacts`);
}
const [input, output, ...names] = process.argv.slice(2);
if (input === '--checksums') {
  if (!output) throw new Error('Usage: --checksums DIRECTORY FILE...');
  checksums(path.resolve(output), names);
} else {
  if (!input || !output || names.length) throw new Error('Usage: release-artifacts.cjs INPUT_DIRECTORY OUTPUT_DIRECTORY');
  const destination = path.resolve(output);
  fs.mkdirSync(destination, { recursive: true });
  if (fs.readdirSync(destination).length) throw new Error('Release staging directory must be empty');
  const staged = [];
  function walk(directory, bucket) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const source = path.join(directory, entry.name);
      if (entry.isDirectory()) walk(source, bucket || entry.name);
      else if (entry.isFile()) {
        // All CLI targets originally share "backdit"; release assets need unique names.
        const name = bucket?.startsWith('backdit-cli-') ? `${bucket}${path.extname(entry.name)}` : entry.name;
        if (staged.some((item) => item.toLowerCase() === name.toLowerCase())) throw new Error(`Duplicate release artifact: ${name}`);
        fs.copyFileSync(source, path.join(destination, name));
        staged.push(name);
      } else throw new Error(`Unsupported artifact entry: ${source}`);
    }
  }
  walk(path.resolve(input));
  checksums(destination, staged);
}
