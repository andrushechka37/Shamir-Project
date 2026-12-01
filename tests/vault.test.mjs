import test from 'node:test';
import assert from 'node:assert/strict';
import {MAX_BYTES, headerInfo, encryptFile, decryptFile} from '../src/vault.mjs';

const data = Uint8Array.from({length: 1024}, (_, i) => i % 256);
const name = '\uFEFFПример №1 🗝.bin';
const sample = await encryptFile(data, name);

test('all ten 3-of-5 subsets recover bytes and name, regardless of order', async () => {
    let count = 0;
    for (let a = 0; a < 3; a++) for (let b = a + 1; b < 4; b++) for (let c = b + 1; c < 5; c++) {
        const restored = await decryptFile(sample.container, [c, a, b].map(i => sample.shares[i]));
        assert.deepEqual(restored, {name, bytes: data}); count++;
    }
    assert.equal(count, 10);
});
test('all ten pairs are insufficient; zero and one are insufficient', async () => {
    await assert.rejects(decryptFile(sample.container, []), /не менее 3/);
    await assert.rejects(decryptFile(sample.container, sample.shares.slice(0, 1)), /не менее 3/);
    for (let a = 0; a < 4; a++) for (let b = a + 1; b < 5; b++)
        await assert.rejects(decryptFile(sample.container, [sample.shares[a], sample.shares[b]]), /не менее 3/);
});
test('four and five correct shares both work', async () => {
    for (const n of [4, 5]) assert.deepEqual((await decryptFile(sample.container, sample.shares.slice(0, n))).bytes, data);
});
test('every supported policy and an empty file', async () => {
    for (let n = 2; n <= 10; n++) for (let k = 2; k <= n; k++) {
        const result = await encryptFile(new Uint8Array(), 'пустой.bin', k, n);
        assert.equal(result.shares.length, n);
        assert.deepEqual(headerInfo(result.container), {id: result.id, k, n});
        assert.deepEqual(await decryptFile(result.container, result.shares.slice(n - k)), {name:'пустой.bin', bytes:new Uint8Array()});
    }
});
test('duplicate share coordinate', async () => {
    const [a,b] = sample.shares;
    await assert.rejects(decryptFile(sample.container, [a,b,a]), /повторяющаяся/);
});
test('mixing unrelated sets', async () => {
    const other = await encryptFile(data, name);
    await assert.rejects(decryptFile(sample.container, [...sample.shares.slice(0, 2), other.shares[2]]), /другому/);
});
test('a valid-looking but changed share fails authentication', async () => {
    const shares = sample.shares.slice(0, 3);
    const [v,id,code] = shares[0].split(':');
    shares[0] = [v,id,(code[0] === 'A' ? 'B' : 'A') + code.slice(1)].join(':');
    await assert.rejects(decryptFile(sample.container, shares), /целостности/);
});
test('bad syntax, zero x, excessive number of shares', async () => {
    let bad = 'SFS1:' + sample.id + ':' + 'A'.repeat(44);
    const rest = sample.shares.slice(1,3);
    await assert.rejects(decryptFile(sample.container, ['oops',...rest]), /формат доли/);
    await assert.rejects(decryptFile(sample.container, [bad,...rest]), /Координата/);
    await assert.rejects(decryptFile(sample.container, [...sample.shares, sample.shares[0]]), /больше/);
});
test('authenticates k, n, nonce, ciphertext and tag', async () => {
    for (const [pos, value] of [[4,2],[5,6],[22,sample.container[22]^1],[34,sample.container[34]^1],[sample.container.length-1,sample.container.at(-1)^1]]) {
        const changed = sample.container.slice(); changed[pos] = value;
        await assert.rejects(decryptFile(changed, sample.shares.slice(0, 3)), /целостности/);
    }
});
test('container magic, ID, truncation and appended bytes', async () => {
    const magic = sample.container.slice(); magic[0] ^= 1;
    const id = sample.container.slice(); id[6] ^= 1;
    const parts = [magic,id,sample.container.subarray(0,15),sample.container.subarray(0,-1),new Uint8Array([...sample.container,0])];
    for (const x of parts) await assert.rejects(decryptFile(x,sample.shares));
});
test('new encryption of same file is different', async () => {
    const other = await encryptFile(data, name);
    assert.notEqual(sample.id, other.id);
    assert.notDeepEqual(sample.container, other.container);
    assert.notDeepEqual(sample.shares, other.shares);
});
test('policy, filenames and payload size are bounded', async () => {
    for (const params of [[1,5],[6,5],[2,11],[2.5,4]]) await assert.rejects(encryptFile(data,name,...params), /Порог/);
    for (const bad of ['', '../secret', 'a\\b', 'x'.repeat(1025), '..']) await assert.rejects(encryptFile(data,bad), /имя/);
    await assert.rejects(encryptFile(new Uint8Array(MAX_BYTES + 1),name), /64/);
});
test('the 64 MiB boundary round-trips exactly', async () => {
    const buf = new Uint8Array(MAX_BYTES);
    buf[0] = 128; buf[buf.length-1] = 234;
    const enc = await encryptFile(buf, 'limit.bin');
    assert.deepEqual((await decryptFile(enc.container, enc.shares.slice(0, 3))).bytes, buf);
});
