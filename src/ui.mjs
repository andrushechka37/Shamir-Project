import {MAX_BYTES, MAX_CONTAINER, MAX_SHARES, headerInfo, encryptFile, decryptFile} from './vault.mjs';

const $ = id => document.getElementById(id);
const modes = ['enc', 'dec'];
const urls = {enc: [], dec: []};
const supported = !!globalThis.crypto?.subtle;
let readingHeader = 0, selectedHeader = null;
const tokens = () => $('tokens').value.split(/\s+/).filter(Boolean);
const textNode = (tag, text) => Object.assign(document.createElement(tag), {textContent: text});
function bytesLabel(n) {
    if (n < 1024) return n + ' Б';
    const useMiB = n >= 1048576;
    return (n / (useMiB ? 1048576 : 1024)).toLocaleString('ru', {maximumFractionDigits: 1}) + (useMiB ? ' МиБ' : ' КиБ');
}
function status(mode, message, error = false) {
    const p = $(mode + '-status');
    p.textContent = message;
    p.classList.toggle('error', error);
}
function download(mode, blob, name, label) {
    const link = textNode('a', label);
    link.href = URL.createObjectURL(blob);
    urls[mode].push(link.href);
    link.download = name;
    return link;
}
function clearOutput(mode) {
    const el = $(mode + '-output');
    el.replaceChildren();
    el.hidden = true;
    urls[mode].forEach(url => URL.revokeObjectURL(url));
    urls[mode] = [];
}
function startAgain(mode) {
    const b = textNode('button', mode === 'enc' ? 'Зашифровать другой файл' : 'Восстановить другой файл');
    b.className = 'secondary';
    b.onclick = () => {
        clearOutput(mode);
        $(mode + '-fields').disabled = false;
        if (mode === 'enc') {
            $('source').value = ''; updateSource();
        } else {
            $('container').value = ''; $('share-files').value = ''; $('tokens').value = '';
            updateContainer();
        }
        status(mode, '');
    };
    return b;
}
for (const mode of modes) {
    $('mode-' + mode).onclick = () => {
        for (const other of modes) {
            $(other).hidden = other !== mode;
            $('mode-' + other).setAttribute('aria-pressed', String(other === mode));
        }
    };
}
function configureOptions(select, max, chosen) {
    select.replaceChildren();
    for (let i = 2; i <= max; i++) select.add(new Option(String(i), String(i)));
    select.value = String(chosen);
}
function updatePolicy() {
    const n = Number($('n').value), k = Number($('k').value);
    $('marks').replaceChildren(...Array.from({length: n}, (_, i) => {
        const bar = document.createElement('span');
        if (i < k) bar.className = 'on';
        return bar;
    }));
    $('policy').textContent = 'Для доступа достаточно ' + k + ' из ' + n + '. Допустимые потери: ' + (n - k) + '.';
}
configureOptions($('n'), MAX_SHARES, 5);
configureOptions($('k'), 5, 3);
$('n').onchange = () => {
    const n = Number($('n').value);
    configureOptions($('k'), n, Math.min(n, Number($('k').value)));
    updatePolicy();
};
$('k').onchange = updatePolicy;
updatePolicy();

function updateSource() {
    const f = $('source').files[0];
    $('source-name').textContent = f?.name || 'Выбрать файл';
    $('source-size').textContent = f ? bytesLabel(f.size) : 'Один файл до 64 МиБ';
    $('encrypt').disabled = !supported || !f || f.size > MAX_BYTES;
    status('enc', f && f.size > MAX_BYTES ? 'Файл превышает лимит 64 МиБ.' : '', true);
}
$('source').onchange = updateSource;
function updateCount() {
    const count = tokens().length;
    $('count').textContent = 'Введено долей: ' + count + (selectedHeader ? ' · требуется ' + selectedHeader.k : '');
    // The core reports the exact reason for an incomplete or invalid set.
    $('decrypt').disabled = !supported || !selectedHeader || !count;
}
async function updateContainer() {
    const seq = ++readingHeader;
    const file = $('container').files[0];
    selectedHeader = null;
    $('container-name').textContent = file?.name || 'Выбрать контейнер';
    $('container-info').textContent = 'Файл с расширением .sfs';
    status('dec', '');
    updateCount();
    if (!file) return;
    try {
        if (file.size > MAX_CONTAINER) throw new Error('Контейнер превышает допустимый размер.');
        const bytes = new Uint8Array(await file.slice(0, 34).arrayBuffer());
        const info = headerInfo(bytes);
        if (seq !== readingHeader) return;
        selectedHeader = info;
        $('container-info').textContent = 'По заголовку требуется ' + info.k + ' из ' + info.n + ' долей.';
    } catch (e) {
        if (seq === readingHeader) status('dec', e.message, true);
    }
    updateCount();
}
$('container').onchange = updateContainer;
$('tokens').oninput = () => {status('dec', ''); updateCount();};
$('share-files').onchange = async () => {
    const files = Array.from($('share-files').files);
    if (!files.length) return;
    $('dec-fields').disabled = true;
    try {
        if (files.length > MAX_SHARES || files.some(f => f.size > 4096)) throw new Error('Выберите до 10 небольших текстовых файлов с долями.');
        const lines = await Promise.all(files.map(f => f.text()));
        if (lines.some(s => s.trim().split(/\s+/).length !== 1 || !s.trim())) throw new Error('Каждый файл должен содержать одну долю.');
        const all = [...tokens(), ...lines.map(s => s.trim())];
        if (all.length > MAX_SHARES) throw new Error('Можно ввести до 10 долей.');
        $('tokens').value = all.join('\n');
        status('dec', '');
    } catch (e) {status('dec', e.message, true);}
    finally {$('dec-fields').disabled = false; $('share-files').value = ''; updateCount();}
};
function elapsed(start) {
    return Math.max(0.1, performance.now() - start).toLocaleString('ru', {maximumFractionDigits: 1}) + ' мс';
}
$('encrypt').onclick = async () => {
    const f = $('source').files[0];
    if (!f) return;
    $('enc-fields').disabled = true;
    status('enc', 'Идёт шифрование…');
    try {
        if (f.size > MAX_BYTES) throw new Error('Файл превышает лимит 64 МиБ.');
        const start = performance.now();
        const result = await encryptFile(new Uint8Array(await f.arrayBuffer()), f.name, Number($('k').value), Number($('n').value));
        const timing = elapsed(start);
        const box = $('enc-output'), title = textNode('h2', 'Контейнер и доли готовы');
        const prefix = 'sfs-' + result.id.slice(0, 12);
        const fileLink = download('enc', new Blob([result.container]), prefix + '.sfs', 'Скачать контейнер');
        fileLink.className = 'download';
        const list = document.createElement('div'); list.className = 'list';
        result.shares.forEach((value, i) => {
            const row = document.createElement('div'); row.className = 'piece';
            row.append(textNode('span', 'Доля ' + (i + 1)), download('enc', new Blob([value + '\n'], {type: 'text/plain'}), prefix + '-share-' + (i + 1) + '.txt', 'Скачать долю ' + (i + 1)));
            list.append(row);
        });
        box.append(title, textNode('p', 'Сохраните контейнер и каждый файл доли. Передайте доли хранителям раздельно до закрытия страницы.'), fileLink, list, startAgain('enc'));
        box.hidden = false;
        status('enc', 'Шифрование и разделение ключа завершены за ' + timing + '.');
    } catch (e) {
        clearOutput('enc'); $('enc-fields').disabled = false; status('enc', e.message, true);
    }
};
$('decrypt').onclick = async () => {
    const f = $('container').files[0]; if (!f) return;
    $('dec-fields').disabled = true;
    status('dec', 'Идёт проверка…');
    try {
        if (f.size > MAX_CONTAINER) throw new Error('Контейнер превышает допустимый размер.');
        const start = performance.now();
        const restored = await decryptFile(new Uint8Array(await f.arrayBuffer()), tokens());
        const timing = elapsed(start);
        const box = $('dec-output');
        const link = download('dec', new Blob([restored.bytes]), restored.name, 'Скачать файл');
        link.className = 'download';
        const info = textNode('p', restored.name + ' · ' + bytesLabel(restored.bytes.length));
        info.className = 'source-name';
        box.append(textNode('h2', 'Файл восстановлен'), info, link, document.createElement('br'), startAgain('dec'));
        box.hidden = false; $('tokens').value = ''; updateCount();
        status('dec', 'Целостность подтверждена. Восстановление заняло ' + timing + '.');
    } catch (e) {
        clearOutput('dec'); $('dec-fields').disabled = false; status('dec', e.message, true);
    }
};
if (!supported) for (const mode of modes) status(mode, 'Web Crypto недоступен. Откройте распакованный index.html в актуальном настольном браузере.', true);
