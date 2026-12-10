/**
 * Company directory card – field checks (contract v1 §3).
 *
 * A card is written by ANOTHER person (the colleague or a company owner).
 * Its fields are foreign input twice over: for the agent (prompt injection)
 * and for anything the agent builds from them (links, dial targets, images).
 * Only contract fields leave this module, each in its checked form; unknown
 * keys stay in the decrypted base so a save keeps them, but they are never
 * shown.
 */

export const CARD_FIELDS = [
    'nickname', 'jobTitle', 'department', 'birthday', 'addresses', 'urls', 'phones', 'emails',
    'notes', 'photo', 'publicKey', 'publicKeyFingerprint',
] as const;
export type CardField = typeof CARD_FIELDS[number];

type Obj = Record<string, unknown>;
type FieldType = 'home' | 'work' | 'other';

const SHORT_TEXT_MAX = 1000;
const NOTES_MAX = 65536;
const PUBLIC_KEY_MAX = 65536;
/** Decoded photo limit: as Base64 it must still fit into the 1 MiB card (contract §3). */
export const PHOTO_MAX_BYTES = 512 * 1024;

const ADDRESS_PARTS = ['street', 'postalCode', 'city', 'region', 'country'] as const;
const PHONE = /^\+?[0-9 ()\-./]{3,40}$/;
const FINGERPRINT = /^[0-9A-Fa-f][0-9A-Fa-f ]{6,126}[0-9A-Fa-f]$/;
const PHOTO = /^(?:data:image\/(jpeg|png|webp);base64,)?([A-Za-z0-9+/=\s]+)$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * Invisible or text-shaping code points, by Unicode property and never by a
 * list: controls (Cc), format characters (Cf: zero-width, bidi, BOM, tags),
 * private use (Co), lone surrogates (Cs), line/paragraph separators (Zl, Zp)
 * and everything that is Default_Ignorable_Code_Point (variation selectors,
 * Hangul fillers, CGJ, Mongolian FVS, the whole tag block, …).
 */
const INVISIBLE = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;
const EMOJI_BASE = /\p{Extended_Pictographic}/u;
const MARK = /\p{M}/u;
/** Combining marks kept after one base character (more is "Zalgo" text, not language). */
export const MARKS_PER_BASE_MAX = 4;

const SPACE_SEPARATOR = /\p{Zs}/u;
/**
 * Blank glyphs that no Unicode property catches (all So, not Zs, not
 * Default_Ignorable) but that render as empty space, so they could encode text
 * like spaces do. Measured against Node's Unicode data: of the usual
 * "invisible character" catalogue, only these three fall outside
 * Cc/Cf/Co/Cs/Zl/Zp/Zs/Default_Ignorable (U+115F, U+1160, U+3164 and U+FFA0
 * are Default_Ignorable and removed already). Named on purpose, so a reader
 * can check each:
 *   U+2800  BRAILLE PATTERN BLANK
 *   U+1D159 MUSICAL SYMBOL NULL NOTEHEAD
 *   U+FFFC  OBJECT REPLACEMENT CHARACTER (a placeholder without content)
 * They are treated exactly like a space.
 */
const BLANK_GLYPHS: ReadonlySet<number> = new Set([0x2800, 0x1d159, 0xfffc]);

/** Space, tab, every Zs separator and the blank glyphs: all become one plain space. */
function isBlank(ch: string): boolean {
    return ch === '\t' || SPACE_SEPARATOR.test(ch) || BLANK_GLYPHS.has(ch.codePointAt(0)!);
}

/** Presentation selector U+FE0E/FE0F: kept once, and only right after an emoji. */
function isPresentationSelector(code: number): boolean {
    return code === 0xfe0e || code === 0xfe0f;
}

/**
 * Free text from other people: NFC, then every INVISIBLE code point removed;
 * tab, every Zs separator and the blank glyphs become one space, line feeds
 * stay (at most two in a row). The only exception is one U+FE0E/FE0F directly
 * after an Extended_Pictographic character (❤️). Combining marks are kept up
 * to MARKS_PER_BASE_MAX after one visible base character.
 */
function visibleText(text: string): string {
    let out = '';
    let prev: 'start' | 'emoji' | 'base' | 'space' | 'mark' | 'selector' = 'start';
    let marks = 0;
    for (const ch of text.normalize('NFC')) {
        if (ch === '\n' || isBlank(ch)) {
            out += ch === '\n' ? '\n' : ' ';
            prev = 'space';
            marks = 0;
            continue;
        }
        if (isPresentationSelector(ch.codePointAt(0)!)) {
            if (prev === 'emoji') {
                out += ch;
                prev = 'selector';
            }
            continue;
        }
        if (INVISIBLE.test(ch)) continue;
        if (MARK.test(ch)) {
            if (prev === 'start' || prev === 'space' || prev === 'selector' || marks >= MARKS_PER_BASE_MAX) continue;
            out += ch;
            marks++;
            prev = 'mark';
            continue;
        }
        out += ch;
        marks = 0;
        prev = EMOJI_BASE.test(ch) ? 'emoji' : 'base';
    }
    // Whitespace carries no text: one space between words, none at the ends of
    // a line, at most one empty line in a row.
    return out.normalize('NFC').replace(/ {2,}/g, ' ').replace(/ *\n */g, '\n').replace(/\n{3,}/g, '\n\n');
}

/*
 * Addresses and links: POSITIVE list. Letters and digits of any script plus
 * the ASCII punctuation the format needs; a Default_Ignorable letter (Hangul
 * filler) is no letter here. Everything else – blanks such as U+2800, marks,
 * symbols, invisible characters – drops the whole value.
 */
const LOCAL_PART = /^[\p{L}\p{N}._%+\-!#$&'*/=?^~]+$/u;
const DOMAIN_LABEL = /^[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?$/u;
const URL_CHARS = /^[\p{L}\p{N}\-._~:/?#[\]@!$&'()*+,;=%]+$/u;
const IGNORABLE = /\p{Default_Ignorable_Code_Point}/u;

/** Most entries one list in a card may show or take (phones, urls, …). */
export const LIST_MAX = 50;

export class CardFieldError extends Error {
    constructor(public readonly field: string, message: string) {
        super(message);
        this.name = 'CardFieldError';
    }
}

function isObject(value: unknown): value is Obj {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function cleanText(value: unknown, max: number): string | undefined {
    if (typeof value !== 'string') return undefined;
    const text = visibleText(value.replace(/\r\n?/g, '\n')).trim();
    return text !== '' && text.length <= max ? text : undefined;
}

function fieldType(value: unknown): FieldType {
    const type = typeof value === 'string' ? value.trim().toLowerCase() : '';
    return type === 'home' || type === 'work' ? type : 'other';
}

/** Normalised e-mail address for comparisons (trimmed, lower case). */
export function addressKey(value: string): string {
    return value.normalize('NFC').trim().toLowerCase();
}

function validMonthDay(month: number, day: number, year = 2000): boolean {
    if (month < 1 || month > 12 || day < 1) return false;
    const date = new Date(Date.UTC(year, month - 1, day));
    return date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

/** `YYYY-MM-DD` or `--MM-DD`, nothing else. */
export function birthdayValue(value: unknown): string | undefined {
    if (typeof value !== 'string') return undefined;
    let match = /^--(\d{2})-(\d{2})$/.exec(value.trim());
    if (match) return validMonthDay(Number(match[1]), Number(match[2])) ? value.trim() : undefined;
    match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value.trim());
    if (!match) return undefined;
    const year = Number(match[1]);
    return year >= 1 && validMonthDay(Number(match[2]), Number(match[3]), year) ? value.trim() : undefined;
}

/** Only http/https becomes a link; without scheme https is assumed. */
export function webUrlValue(value: unknown): string | undefined {
    if (typeof value !== 'string') return undefined;
    const input = value.trim();
    if (!input || input.length > 2048 || !URL_CHARS.test(input) || IGNORABLE.test(input)) return undefined;
    const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(input) && !/^[^:/]+\.[^:/]+:\d+(?:[/?#]|$)/.test(input);
    try {
        const url = new URL(hasScheme ? input : `https://${input.replace(/^\/+/, '')}`);
        if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined;
        if (!url.hostname || !url.hostname.includes('.')) return undefined;
        return url.href;
    } catch {
        return undefined;
    }
}

export function phoneValue(value: unknown): string | undefined {
    const text = cleanText(value, 40);
    if (text === undefined || !PHONE.test(text)) return undefined;
    return (text.match(/[0-9]/g) ?? []).length >= 3 ? text : undefined;
}

export function emailValue(value: unknown): string | undefined {
    if (typeof value !== 'string') return undefined;
    const email = value.normalize('NFC').trim();
    if (email.length > 254 || IGNORABLE.test(email)) return undefined;
    const at = email.lastIndexOf('@');
    const local = email.slice(0, at);
    const labels = email.slice(at + 1).split('.');
    if (at < 1 || local.length > 64 || !LOCAL_PART.test(local) || local.startsWith('.') || local.endsWith('.') || local.includes('..')) {
        return undefined;
    }
    return labels.length >= 2 && labels.every(label => label.length <= 63 && DOMAIN_LABEL.test(label)) ? email : undefined;
}

export function fingerprintValue(value: unknown): string | undefined {
    return typeof value === 'string' && FINGERPRINT.test(value.trim()) ? value.trim() : undefined;
}

export interface PhotoInfo {
    mime_type: 'image/jpeg' | 'image/png' | 'image/webp';
    size_bytes: number;
}

function sniffImage(bytes: Uint8Array): PhotoInfo['mime_type'] | undefined {
    const at = (offset: number, ...signature: number[]): boolean => signature.every((b, i) => bytes[offset + i] === b);
    if (bytes.length >= 4 && at(0, 0xff, 0xd8, 0xff)) return 'image/jpeg';
    if (bytes.length >= 8 && at(0, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return 'image/png';
    if (bytes.length >= 12 && at(0, 0x52, 0x49, 0x46, 0x46) && at(8, 0x57, 0x45, 0x42, 0x50)) return 'image/webp';
    return undefined;
}

/**
 * Photo only as real image data: Base64 (optionally in a `data:image/…;base64,`
 * frame), JPEG/PNG/WebP by magic bytes, declared type equal to the real one,
 * at most 512 KiB. Returns the canonical data URL and its description.
 */
export function photoValue(value: unknown): { dataUrl: string; info: PhotoInfo } | undefined {
    if (typeof value !== 'string' || value.length > PHOTO_MAX_BYTES * 2) return undefined;
    const match = PHOTO.exec(value.trim());
    if (!match) return undefined;
    const base64 = match[2].replace(/\s+/g, '');
    if (!BASE64.test(base64)) return undefined;
    const bytes = Uint8Array.from(Buffer.from(base64, 'base64'));
    if (bytes.length === 0 || bytes.length > PHOTO_MAX_BYTES) return undefined;
    const mime = sniffImage(bytes);
    if (!mime || (match[1] !== undefined && `image/${match[1]}` !== mime)) return undefined;
    return { dataUrl: `data:${mime};base64,${base64}`, info: { mime_type: mime, size_bytes: bytes.length } };
}

/**
 * ASCII-armored OpenPGP public key. Armor headers (`Comment:` …) are free
 * text and therefore dropped; the result is the key block without them.
 */
export function publicKeyValue(value: unknown): string | undefined {
    if (typeof value !== 'string' || value.length > PUBLIC_KEY_MAX) return undefined;
    const lines = value.replace(/\r\n?/g, '\n').trim().split('\n').map(line => line.trim());
    if (lines[0] !== '-----BEGIN PGP PUBLIC KEY BLOCK-----' || lines[lines.length - 1] !== '-----END PGP PUBLIC KEY BLOCK-----') {
        return undefined;
    }
    let i = 1;
    while (i < lines.length - 1 && /^[A-Za-z][A-Za-z0-9-]*: /.test(lines[i])) i++;
    const body = lines.slice(i, -1).filter(line => line !== '');
    if (body.length === 0 || !body.every(line => /^=?[A-Za-z0-9+/]+=*$/.test(line))) return undefined;
    return ['-----BEGIN PGP PUBLIC KEY BLOCK-----', '', ...body, '-----END PGP PUBLIC KEY BLOCK-----'].join('\n');
}

function addressValue(entry: unknown): Obj | undefined {
    if (!isObject(entry)) return undefined;
    const address: Obj = { type: fieldType(entry.type) };
    for (const part of ADDRESS_PARTS) {
        if (entry[part] === undefined || entry[part] === '') continue;
        const text = cleanText(entry[part], 500);
        if (text === undefined) return undefined;
        address[part] = text;
    }
    return ADDRESS_PARTS.some(part => address[part] !== undefined) ? address : undefined;
}

function urlEntry(entry: unknown): Obj | undefined {
    if (!isObject(entry)) return undefined;
    const url = webUrlValue(entry.url);
    return url === undefined ? undefined : { type: fieldType(entry.type), url };
}

function phoneEntry(entry: unknown): Obj | undefined {
    if (!isObject(entry)) return undefined;
    const number = phoneValue(entry.number);
    return number === undefined ? undefined : { number, type: fieldType(entry.type) };
}

function emailEntry(entry: unknown): Obj | undefined {
    if (!isObject(entry)) return undefined;
    const email = emailValue(entry.email);
    return email === undefined ? undefined : { email, type: fieldType(entry.type) };
}

interface Checked {
    /** Value for the stored card (what the web and the apps read). */
    stored: unknown;
    /** Value for the agent (photo as description instead of the image bytes). */
    shown: unknown;
}

/** One contract field: `undefined` = invalid. Lists are checked per entry. */
function checkField(key: CardField, value: unknown): { checked?: Checked; droppedEntries: number } {
    const list = (entry: (e: unknown) => Obj | undefined): { checked?: Checked; droppedEntries: number } => {
        if (!Array.isArray(value)) return { droppedEntries: 0 };
        const ok = value.slice(0, LIST_MAX).map(entry).filter((e): e is Obj => e !== undefined);
        return { checked: ok.length ? { stored: ok, shown: ok } : undefined, droppedEntries: value.length - ok.length };
    };
    const single = (v: unknown): { checked?: Checked; droppedEntries: number } =>
        ({ checked: v === undefined ? undefined : { stored: v, shown: v }, droppedEntries: 0 });
    switch (key) {
        case 'nickname': case 'jobTitle': case 'department': return single(cleanText(value, SHORT_TEXT_MAX));
        case 'notes': return single(cleanText(value, NOTES_MAX));
        case 'birthday': return single(birthdayValue(value));
        case 'publicKey': return single(publicKeyValue(value));
        case 'publicKeyFingerprint': return single(fingerprintValue(value));
        case 'addresses': return list(addressValue);
        case 'urls': return list(urlEntry);
        case 'phones': return list(phoneEntry);
        case 'emails': return list(emailEntry);
        case 'photo': {
            const photo = photoValue(value);
            return { checked: photo && { stored: photo.dataUrl, shown: photo.info }, droppedEntries: 0 };
        }
    }
}

export interface AddressClaims {
    /** Server (default) addresses of ALL directory members, normalised. */
    serverAddresses: ReadonlySet<string>;
    /** Extra addresses claimed by more than one card: they belong to nobody. */
    contested: ReadonlySet<string>;
}

export interface CardForAgent {
    fields: Obj;
    /** Contract fields whose value failed the check (names only, never values). */
    rejected_fields: string[];
    /** Number of keys outside the contract; kept on save, never shown. */
    unrecognized_field_count: number;
}

/** Extra addresses of a decrypted card, for the claim count across all cards. */
export function claimedAddresses(raw: Obj): string[] {
    if (!Array.isArray(raw.emails)) return [];
    const out = new Set<string>();
    for (const entry of raw.emails) {
        const checked = emailEntry(entry);
        if (checked) out.add(addressKey(String(checked.email)));
    }
    return [...out];
}

/**
 * What the agent may see of a decrypted card: contract fields only, each
 * checked. An extra address never covers a member's server address and never
 * one that another card claims as well.
 */
export function cardFieldsForAgent(raw: Obj, claims: AddressClaims): CardForAgent {
    const fields: Obj = {};
    const rejected: string[] = [];
    for (const key of CARD_FIELDS) {
        if (raw[key] === undefined || raw[key] === null || raw[key] === '') continue;
        const { checked, droppedEntries } = checkField(key, raw[key]);
        let shown = checked?.shown;
        if (key === 'emails' && Array.isArray(shown)) {
            const own = shown.filter(e => {
                const k = addressKey(String((e as Obj).email));
                return !claims.serverAddresses.has(k) && !claims.contested.has(k);
            });
            if (own.length !== shown.length) rejected.push('emails');
            shown = own.length ? own : undefined;
        }
        if (shown !== undefined) fields[key] = shown;
        if ((checked === undefined || droppedEntries > 0) && !rejected.includes(key)) rejected.push(key);
    }
    const unrecognized = Object.keys(raw).filter(key => !(CARD_FIELDS as readonly string[]).includes(key)).length;
    return { fields, rejected_fields: rejected, unrecognized_field_count: unrecognized };
}

/**
 * Changes written by the agent: only contract fields, each valid as a whole
 * (no silent dropping on write). Empty value (null, "", []) = delete the key.
 * Extra addresses must not be the server address of any directory member.
 */
export function checkCardChanges(changes: unknown, serverAddresses: ReadonlySet<string>): Obj {
    if (!isObject(changes)) throw new CardFieldError('fields', 'fields must be an object');
    const result: Obj = {};
    for (const [key, value] of Object.entries(changes)) {
        if (!(CARD_FIELDS as readonly string[]).includes(key)) {
            throw new CardFieldError(key, `${key} is not a card field (allowed: ${CARD_FIELDS.join(', ')})`);
        }
        if (value === null || value === '' || (Array.isArray(value) && value.length === 0)) {
            result[key] = null;
            continue;
        }
        const { checked, droppedEntries } = checkField(key as CardField, value);
        if (checked === undefined || droppedEntries > 0) throw new CardFieldError(key, `${key} has an invalid value`);
        if (key === 'emails') {
            for (const entry of checked.stored as Obj[]) {
                if (serverAddresses.has(addressKey(String(entry.email)))) {
                    throw new CardFieldError(key, `${String(entry.email)} is the default address of a directory member`);
                }
            }
        }
        result[key] = checked.stored;
    }
    return result;
}

/**
 * Base (last decrypted card, unknown keys included) plus changes; `null`
 * deletes a key.
 */
export function mergeCard(base: Obj, changes: Obj): Obj {
    const result = Object.create(null) as Obj;
    const put = (key: string, value: unknown): void => {
        Object.defineProperty(result, key, { value, enumerable: true, writable: true, configurable: true });
    };
    for (const [key, value] of Object.entries(base)) put(key, value);
    for (const [key, value] of Object.entries(changes)) {
        if (value === null) delete result[key];
        else put(key, value);
    }
    return result;
}
