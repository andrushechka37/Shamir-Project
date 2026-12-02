import os from 'node:os';
import {performance} from 'node:perf_hooks';
import {writeFile} from 'node:fs/promises';
import {randomFillSync} from 'node:crypto';
import assert from 'node:assert/strict';
import {encryptFile, decryptFile} from '../src/vault.mjs';

const result = {runtime:process.version, openssl:process.versions.openssl, os:os.type()+' '+os.release(),
    arch:os.arch(), cpu:os.cpus()[0].model, runs:7, warmups:2, k:3, n:5, measurements:[]};
for (const mib of [1,8,32]) {
    const data = randomFillSync(new Uint8Array(mib * 1048576));
    const encMs = [], decMs = [];
    for (let i = -result.warmups; i < result.runs; i++) {
        const t0 = performance.now();
        const enc = await encryptFile(data, 'sample.bin', 3, 5);
        const t1 = performance.now();
        const restored = await decryptFile(enc.container, [enc.shares[0], enc.shares[2], enc.shares[4]]);
        const t2 = performance.now();
        assert.deepEqual(restored.bytes, data);
        if (i >= 0) {encMs.push(t1-t0); decMs.push(t2-t1);}
    }
    const median = a => [...a].sort((a,b) => a-b)[3];
    result.measurements.push({mib,encMs,decMs,medianEncMs:median(encMs),medianDecMs:median(decMs)});
}
const json = JSON.stringify(result, null, 2) + '\n';
if (process.argv[2]) await writeFile(process.argv[2], json, {flag:'wx'});
console.log(json);
