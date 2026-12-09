/**
 * Signaturformat 2 (#463b4adc): Bekannte-Antwort-Vektoren und der
 * Produktivpfad loadSignature des Proxys.
 *
 * Die Vektordatei ist eine Kopie aus dem src-Repo
 * (tests/fixtures/signatur-format2.json); sie muss Byte für Byte gleich
 * bleiben – sonst lesen Web und MCP-Client verschiedene Formate.
 *
 * Fehltrefferzahl auf dem sauberen Baum: 0 Fehltreffer (10.12.2026, 1 Datei).
 */
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const tess = vi.hoisted(() => ({ createWorker: vi.fn(), terminate: vi.fn() }));
vi.mock('tesseract.js', () => ({ createWorker: tess.createWorker }));

import { McpDecryptingProxy } from '../src/proxy';
import { toBase64, toHex } from '../src/crypto/encoding';
import {
    SignaturFormatFehler,
    signaturFeldEntschluesseln,
    signaturFeldschluessel,
    signaturFormatLesen,
    type Signaturfeld,
} from '../src/crypto/signatur';
import { aesGcmRaw, fakeServer, rnd, toolCall, utf8 } from './helpers/vault';

interface Zeile { format?: unknown; iv: string; encrypted_name: string; encrypted_content_html: string; encrypted_content_text: string | null }
interface Fall { id: string; master_key_hex: string; iv_hex: string; klartext: { name: string; html: string; text: string }; zeile: Zeile; feldschluessel_hex?: Record<Signaturfeld, string> }
interface Abzulehnen { id: string; master_key_hex: string; zeile: Zeile; erwartet: string }
const KAT = JSON.parse(readFileSync(new URL('./fixtures/signatur-format2.json', import.meta.url), 'utf-8')) as {
    format2: Fall[]; format1: Fall[]; abzulehnen: Abzulehnen[];
};

const hex = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, 'hex'));
const SPALTE: Record<Signaturfeld, keyof Zeile> = { name: 'encrypted_name', html: 'encrypted_content_html', text: 'encrypted_content_text' };

async function zeileLesen(z: Zeile, mk: Uint8Array): Promise<Record<Signaturfeld, string | null>> {
    const format = signaturFormatLesen(z.format);
    const aus = { name: null, html: null, text: null } as Record<Signaturfeld, string | null>;
    for (const feld of ['name', 'html', 'text'] as Signaturfeld[]) {
        const c = z[SPALTE[feld]] as string | null;
        aus[feld] = c === null ? null : await signaturFeldEntschluesseln(format, feld, c, z.iv, mk);
    }
    return aus;
}

describe('Signaturformat 2: Bekannte-Antwort-Vektoren', () => {
    it('die Vektordatei ist nicht leer (sonst liefen die Schleifen über nichts)', () => {
        expect(KAT.format2.length).toBe(3);
        expect(KAT.format1.length).toBe(2);
        expect(KAT.abzulehnen.length).toBe(9);
    });

    it('Feldschlüssel per HKDF stimmen Byte für Byte', async () => {
        let n = 0;
        for (const f of KAT.format2) {
            for (const [feld, erwartet] of Object.entries(f.feldschluessel_hex ?? {})) {
                expect(toHex(await signaturFeldschluessel(hex(f.master_key_hex), hex(f.iv_hex), feld as Signaturfeld)), `${f.id}/${feld}`).toBe(erwartet);
                n++;
            }
        }
        expect(n).toBeGreaterThanOrEqual(8);
    });

    it('Format 2 und Format 1 liefern die Klartexte', async () => {
        for (const f of [...KAT.format2, ...KAT.format1]) {
            const aus = await zeileLesen(f.zeile, hex(f.master_key_hex));
            expect(aus.name, f.id).toBe(f.klartext.name);
            expect(aus.html, f.id).toBe(f.klartext.html);
            if (f.zeile.encrypted_content_text !== null) {
                expect(aus.text, f.id).toBe(f.klartext.text);
            }
        }
    });

    it('jede abzulehnende Zeile wird abgelehnt, mit der erwarteten Art', async () => {
        for (const f of KAT.abzulehnen) {
            const fehler = await zeileLesen(f.zeile, hex(f.master_key_hex)).then(() => null, (e: unknown) => e);
            expect(fehler, f.id).not.toBeNull();
            if (f.erwartet === 'AUTH') {
                expect((fehler as Error).name, f.id).toBe('OperationError');
            } else {
                expect(fehler, f.id).toBeInstanceOf(SignaturFormatFehler);
                expect((fehler as SignaturFormatFehler).kennung, f.id).toBe(f.erwartet);
            }
        }
    });

    it('Formatlesen: fehlend = 1, nur die ganzen Zahlen 1 und 2', () => {
        expect(signaturFormatLesen(undefined)).toBe(1);
        expect(signaturFormatLesen(null)).toBe(1);
        expect(signaturFormatLesen(1)).toBe(1);
        expect(signaturFormatLesen(2)).toBe(2);
        for (const w of [0, 3, -1, '2', '1', 2.5, true, {}, []]) {
            expect(() => signaturFormatLesen(w), JSON.stringify(w)).toThrow(SignaturFormatFehler);
        }
    });
});

// ── Produktivpfad: der Proxy lädt die Standardsignatur beim Start ──

let stderr: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
    stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    tess.createWorker.mockReset();
    tess.createWorker.mockResolvedValue({ terminate: vi.fn() });
});
afterEach(async () => { await new Promise(r => setTimeout(r, 10)); vi.unstubAllGlobals(); stderr.mockRestore(); });
const log = (): string => stderr.mock.calls.map(c => String(c[0])).join('');

async function aiKeys() {
    const vaultKey = 'tmv_' + toHex(rnd(16));
    const masterKey = new Uint8Array(await webcrypto.subtle.digest('SHA-256', utf8(vaultKey)));
    const iv = rnd(12);
    const ctTag = await aesGcmRaw(masterKey, iv, rnd(3200));
    const php = new Uint8Array([...iv, ...ctTag.slice(-16), ...ctTag.slice(0, -16)]);
    return { vaultKey, masterKey, keys: { encrypted_private_key: toHex(php), private_key_layout: 'php', x25519_public_key: toHex(rnd(32)), mlkem_public_key: toHex(rnd(1568)) } };
}

async function f2Html(mk: Uint8Array, iv: Uint8Array, html: string): Promise<string> {
    return toBase64(await aesGcmRaw(await signaturFeldschluessel(mk, iv, 'html'), iv, utf8(html)));
}

async function sendeMitSignatur(sig: Record<string, unknown>): Promise<string> {
    const m = await aiKeys();
    const daten = typeof sig.__baue === 'function' ? await (sig.__baue as (mk: Uint8Array) => Promise<Record<string, unknown>>)(m.masterKey) : sig;
    const calls = fakeServer((name) => (name === 'get_vault_keys' ? { data: m.keys } : name === 'get_default_signature' ? { success: true, data: { has_signature: true, auto_insert_new: true, auto_insert_reply: false, ...daten } } : {}));
    const proxy = new McpDecryptingProxy({ endpoint: 'https://example.test', apiKey: 'tma_x', vaultKey: m.vaultKey });
    await proxy.bootstrap();
    await proxy.handleRequest(toolCall('send_email', { body: 'Hallo' }));
    return calls.find(c => c.name === 'send_email')!.args.body as string;
}

describe('loadSignature liest Format 1 und 2', () => {
    it('Format 2 wird mit dem Feldschlüssel gelesen und angehängt', async () => {
        const iv = rnd(12);
        const body = await sendeMitSignatur({ __baue: async (mk: Uint8Array) => ({ format: 2, iv: toBase64(iv), encrypted_content_html: await f2Html(mk, iv, '<p>Grüße 😀</p>') }) });
        expect(body).toBe('Hallo<br><br><p>Grüße 😀</p>');
    });

    it('Format 1 (und fehlendes format) wird weiter gelesen', async () => {
        for (const format of [1, undefined]) {
            const iv = rnd(12);
            const body = await sendeMitSignatur({ __baue: async (mk: Uint8Array) => ({ ...(format ? { format } : {}), iv: toBase64(iv), encrypted_content_html: toBase64(await aesGcmRaw(mk, iv, utf8('-- Alt'))) }) });
            expect(body, String(format)).toBe('Hallo<br><br>-- Alt');
        }
    });

    it('Format-2-Zeile mit format 1 gemeldet: wird NICHT gelesen (kein stiller Wechsel)', async () => {
        const iv = rnd(12);
        const body = await sendeMitSignatur({ __baue: async (mk: Uint8Array) => ({ format: 1, iv: toBase64(iv), encrypted_content_html: await f2Html(mk, iv, 'f2') }) });
        expect(body).toBe('Hallo');
        expect(log()).toMatch(/Failed to load signature/);
    });

    it('unbekanntes Format: abgelehnt mit Meldung, nichts angehängt', async () => {
        const iv = rnd(12);
        const body = await sendeMitSignatur({ __baue: async (mk: Uint8Array) => ({ format: 3, iv: toBase64(iv), encrypted_content_html: await f2Html(mk, iv, 'x') }) });
        expect(body).toBe('Hallo');
        expect(log()).toMatch(/Failed to load signature: Unsupported signature format: 3/);
    });
});
