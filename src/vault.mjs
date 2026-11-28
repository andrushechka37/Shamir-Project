import {split, combine} from '../vendor/shamir.mjs';

export const MAX_BYTES = 64 * 1024 * 1024;
export const MAX_SHARES = 10;
const HEADER = 34, TAG = 16, MAX_NAME = 1024;
export const MAX_CONTAINER = MAX_BYTES + HEADER + TAG + 2 + MAX_NAME;
const magic = [83, 70, 83, 49]; // ASCII SFS1
const utf8 = new TextEncoder();
const decode = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});

function checkPolicy(k, n) {
    if (!Number.isInteger(k) || !Number.isInteger(n) || k < 2 || k > n || n > MAX_SHARES) {
        throw new Error('Порог должен быть от 2 до общего числа долей. Всего допустимо от 2 до 10 долей.');
    }
}

function hex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function token(id, share) {
    const encoded = btoa(String.fromCharCode(...share)).replaceAll('+', '-').replaceAll('/', '_');
    return 'SFS1:' + id + ':' + encoded;
}

function readToken(text, id) {
    const match = /^SFS1:([a-f0-9]{32}):([A-Za-z0-9_-]{44})$/.exec(text.trim());
    if (!match) throw new Error('Неверный формат доли. Вставьте полную строку SFS1 или загрузите файл доли.');
    if (match[1] !== id) throw new Error('Доля относится к другому контейнеру.');
    const bytes = Uint8Array.from(atob(match[2].replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
    if (bytes[32] === 0) throw new Error('Координата доли повреждена.');
    return bytes;
}

function validateName(name) {
    if (typeof name !== 'string' || !name || name === '.' || name === '..' || /[\x00-\x1f\x7f/\\]/.test(name)) {
        throw new Error('Некорректное имя файла.');
    }
    const bytes = utf8.encode(name);
    if (decode.decode(bytes) !== name) throw new Error('Имя файла содержит некорректный символ Unicode.');
    if (bytes.length > MAX_NAME) throw new Error('Слишком длинное имя файла.');
    return bytes;
}

export function headerInfo(data) {
    if (!(data instanceof Uint8Array) || data.length < HEADER || magic.some((b, i) => data[i] !== b)) {
        throw new Error('Выберите контейнер SFS1, созданный в этом приложении.');
    }
    const k = data[4], n = data[5];
    checkPolicy(k, n);
    return {k, n, id: hex(data.subarray(6, 22))};
}

export async function encryptFile(bytes, name, k = 3, n = 5) {
    checkPolicy(k, n);
    if (!(bytes instanceof Uint8Array) || bytes.length > MAX_BYTES) throw new Error('Допустим один файл до 64 МиБ.');
    const filename = validateName(name);
    const head = new Uint8Array(HEADER);
    head.set(magic); head[4] = k; head[5] = n;
    crypto.getRandomValues(head.subarray(6)); // 16-byte set ID followed by a 12-byte IV
    const id = hex(head.subarray(6, 22));
    const keyBytes = crypto.getRandomValues(new Uint8Array(32));
    const payload = new Uint8Array(2 + filename.length + bytes.length);
    new DataView(payload.buffer).setUint16(0, filename.length);
    payload.set(filename, 2);
    payload.set(bytes, 2 + filename.length);
    let pieces = [];
    try {
        const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
        pieces = await split(keyBytes, n, k);
        const encrypted = new Uint8Array(await crypto.subtle.encrypt({
            name: 'AES-GCM', iv: head.subarray(22), additionalData: head, tagLength: 128,
        }, key, payload));
        const container = new Uint8Array(HEADER + encrypted.length);
        container.set(head);
        container.set(encrypted, HEADER);
        return {id, container, shares: pieces.map(p => token(id, p))};
    } finally {
        keyBytes.fill(0);
        payload.fill(0);
        pieces.forEach(p => p.fill(0));
    }
}

export async function decryptFile(container, tokens) {
    const {id, k, n} = headerInfo(container);
    if (container.length < HEADER + TAG + 3 || container.length > MAX_CONTAINER) throw new Error('Неверная длина контейнера.');
    if (!Array.isArray(tokens) || tokens.length < k) throw new Error('Для восстановления нужно не менее ' + k + ' разных долей.');
    if (tokens.length > n) throw new Error('Число введённых долей больше числа выданных.');
    const coords = new Set(), pieces = [];
    let rawKey, plain;
    try {
        for (const text of tokens) {
            const piece = readToken(text, id);
            pieces.push(piece);
            if (coords.has(piece[32])) throw new Error('Обнаружена повторяющаяся доля. Используйте разные доли.');
            coords.add(piece[32]);
        }
        rawKey = await combine(pieces);
        const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
        try {
            plain = new Uint8Array(await crypto.subtle.decrypt({
                name: 'AES-GCM', iv: container.subarray(22, 34),
                additionalData: container.subarray(0, HEADER), tagLength: 128,
            }, key, container.subarray(HEADER)));
        } catch {
            throw new Error('Проверка целостности не пройдена. Проверьте контейнер и выбранные доли.');
        }
        if (plain.length < 3) throw new Error('Неверный формат данных.');
        const length = new DataView(plain.buffer).getUint16(0);
        if (!length || length > MAX_NAME || 2 + length > plain.length || plain.length - 2 - length > MAX_BYTES) {
            throw new Error('Неверная длина данных или имени.');
        }
        const name = decode.decode(plain.subarray(2, 2 + length));
        validateName(name);
        return {name, bytes: plain.slice(2 + length)};
    } finally {
        pieces.forEach(p => p.fill(0));
        rawKey?.fill(0);
        plain?.fill(0);
    }
}
