import {readFile, writeFile} from 'node:fs/promises';
import {stripTypeScriptTypes} from 'node:module';

const root = new URL('../', import.meta.url);
const read = path => readFile(new URL(path, root), 'utf8');
const save = (path, text) => writeFile(new URL(path, root), text);
const random = await read('vendor/csprng.ts');
const upstream = (await read('vendor/index.ts')).replace("import {getRandomBytes} from 'shamir-secret-sharing/csprng';", '');
const vendor = '// Privy shamir-secret-sharing 0.0.4, Apache-2.0. See vendor/LICENSE.\n' +
    stripTypeScriptTypes(random.replace('export function ', 'function ') + '\n' + upstream);
await save('vendor/shamir.mjs', vendor);
const core = (await read('src/vault.mjs')).replace("import {split, combine} from '../vendor/shamir.mjs';", '');
const ui = (await read('src/ui.mjs')).replace(/^import .* from '.\/vault.mjs';$/m, '');
const script = [vendor, core, ui].join('\n').replace(/^export /gm, '');
const compiledStyle = await read('src/style.css');
const page = (await read('src/page.html'))
    .replace('/* STYLE */', () => '\n' + compiledStyle)
    .replace('/* SCRIPT */', () => '\n' + script);
await save('index.html', page);
