// Execute the embedded deliverable script against a small in-memory DOM adapter.
// Web Crypto, File, Blob, downloads as blob URLs, and all application code are real.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {runInNewContext} from 'node:vm';
import {resolveObjectURL} from 'node:buffer';

class Element {
    constructor(tag) {
        this.tag = tag; this.children = []; this.files = []; this.value = ''; this.textContent = '';
        this.classList = {toggle: (name,on) => {this.className = on ? name : '';}};
    }
    append(...children) {this.children.push(...children);}
    replaceChildren(...children) {this.children = children;}
    add(option) {this.children.push(option);}
    setAttribute(name,value) {this[name] = value;}
    find(tag) {return this.children.flatMap(el => [...(el.tag === tag ? [el] : []), ...el.find(tag)]);}
}

test('standalone UI: disk file to downloads, two-share error, mixed file/text input, recovery and reset', async () => {
    const html = await readFile(new URL('../index.html', import.meta.url), 'utf8');
    const elements = new Map(Array.from(html.matchAll(/<([a-z]+)\b[^>]*\bid="([^"]+)"/g),
        m => [m[2], new Element(m[1])]));
    const get = id => {assert.ok(elements.has(id), 'Missing element: '+id); return elements.get(id);};
    const document = {getElementById:get, createElement:tag => new Element(tag)};
    const script = html.match(/<script type="module">([\s\S]+?)<\/script>/)[1];
    const sandbox = {document, Option: class extends Element {}, performance, crypto, URL, Blob,
        TextEncoder, TextDecoder, Uint8Array, Number, Array, btoa, atob};
    // Keep the tested code and its ordinary arrays in one realm, matching the browser.
    delete sandbox.Array;
    delete sandbox.Number;
    runInNewContext(script, sandbox);
    const input = new File([Uint8Array.of(0,255,1,128)], 'файл.bin');
    get('source').files = [input]; get('source').onchange();
    assert.equal(get('encrypt').disabled, false);
    await get('encrypt').onclick();
    const links = get('enc-output').find('a');
    assert.equal(links.length, 6, get('enc-status').textContent);
    const [container,...shares] = links.map(a => new File([resolveObjectURL(a.href)], a.download));
    get('mode-dec').onclick();
    assert.equal(get('enc').hidden, true);
    get('container').files = [container]; await get('container').onchange();
    get('share-files').files = [shares[0],shares[2]]; await get('share-files').onchange();
    await get('decrypt').onclick();
    assert.match(get('dec-status').textContent, /не менее 3/);
    assert.deepEqual(get('dec-output').find('a'), []);
    get('tokens').value += '\n'+await shares[4].text(); get('tokens').oninput();
    await get('decrypt').onclick();
    const [out] = get('dec-output').find('a');
    assert.ok(out, get('dec-status').textContent);
    assert.equal(out.download,input.name);
    assert.deepEqual(await resolveObjectURL(out.href).arrayBuffer(), await input.arrayBuffer());
    const ref = out.href;
    get('dec-output').find('button')[0].onclick();
    assert.equal(resolveObjectURL(ref), undefined);
    assert.equal(get('dec-output').hidden,true);
});
