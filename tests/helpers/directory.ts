/**
 * Test helpers for the company directory card: real key pairs and a small
 * in-memory server that follows contract v1 §4 (version check 250, exact
 * reader set with current key_fp 251, form 253). It only checks what the
 * real server checks; the crypto is never faked.
 */
import { webcrypto } from 'node:crypto';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { directoryReaderFingerprint, type DirectoryCardReader } from '../../src/crypto/directory-card-crypto';

type Obj = Record<string, unknown>;

export interface TestReader {
    reader: DirectoryCardReader;
    keys: { x25519PrivateKey: Uint8Array; mlKemPrivateKey: Uint8Array };
}

export async function makeReader(uuid: string, kind = 'human'): Promise<TestReader> {
    const pair = await webcrypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']) as unknown as {
        publicKey: Parameters<typeof webcrypto.subtle.exportKey>[1];
        privateKey: Parameters<typeof webcrypto.subtle.exportKey>[1];
    };
    const pub = new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey));
    const pkcs8 = new Uint8Array(await webcrypto.subtle.exportKey('pkcs8', pair.privateKey));
    const kem = ml_kem1024.keygen();
    const x = Buffer.from(pub).toString('base64');
    const m = Buffer.from(kem.publicKey).toString('base64');
    return {
        reader: { reader_uuid: uuid, kind, key_fp: directoryReaderFingerprint(x, m), x25519_public_key: x, mlkem_public_key: m, capsule: 'missing' },
        keys: { x25519PrivateKey: pkcs8.slice(pkcs8.length - 32), mlKemPrivateKey: kem.secretKey },
    };
}

export interface ServerCard {
    version: number;
    ciphertext: string;
    nonce: string;
    capsules: Map<string, Obj>;
    updated_by: string;
}

export interface DirectoryMember {
    uuid: string;
    kind: 'human' | 'ai';
    firstName: string;
    email: string;
    canEdit: boolean;
}

/** In-memory directory of one company as seen by one caller (`me`). */
export class FakeDirectory {
    cards = new Map<string, ServerCard>();
    readers: TestReader[] = [];
    calls: { name: string; args: Obj }[] = [];
    /** Hook to change the world between the proxy's steps (concurrent edits). */
    beforeSave: ((args: Obj) => void) | null = null;
    /** Server fields to add to or override in one member's list entry (hostile server/colleague data). */
    contactExtra = new Map<string, Obj>();
    /** Fields to override in one member's available card entry. */
    cardExtra = new Map<string, Obj>();

    constructor(public company: string, public me: string, public members: DirectoryMember[]) {}

    reader(uuid: string): TestReader {
        const r = this.readers.find(x => x.reader.reader_uuid === uuid);
        if (!r) throw new Error(`no reader ${uuid}`);
        return r;
    }

    capsuleState(card: ServerCard | undefined, r: TestReader): string {
        const held = card?.capsules.get(r.reader.reader_uuid);
        if (!held) return 'missing';
        return held.key_fp === r.reader.key_fp ? 'present' : 'outdated';
    }

    handle(name: string, args: Obj): Obj {
        this.calls.push({ name, args });
        switch (name) {
            case 'list_directory_contacts': return { directory_contacts: this.members.map(m => this.contact(m)) };
            case 'get_directory_card_readers': {
                const card = this.cards.get(String(args.member_uuid));
                return {
                    card_version: card?.version ?? 0,
                    readers: this.readers.map(r => ({ ...r.reader, capsule: this.capsuleState(card, r) })),
                };
            }
            case 'save_directory_card': return this.save(args);
            case 'add_directory_card_capsules': return this.add(args);
        }
        throw new Error(`unexpected tool ${name}`);
    }

    private contact(m: DirectoryMember): Obj {
        const base = {
            uuid: m.uuid, source: 'directory', kind: m.kind, firstName: m.firstName, lastName: 'Test', company: 'Example Ltd',
            company_uuid: this.company, can_manage: false, can_set_address: false, can_edit_card: m.canEdit,
            emails: [{ email: m.email, type: 'work', primary: true }],
            ...this.contactExtra.get(m.uuid),
        };
        if (m.kind !== 'human') return { ...base, card: { status: 'not_supported' } };
        const card = this.cards.get(m.uuid);
        if (!card) return { ...base, card: { status: 'none' } };
        const mine = card.capsules.get(this.me);
        const meReader = this.readers.find(r => r.reader.reader_uuid === this.me);
        if (!mine || !meReader || mine.key_fp !== meReader.reader.key_fp) {
            return { ...base, card: { status: 'not_shared_with_you', card_version: card.version } };
        }
        const missing = this.readers.filter(r => this.capsuleState(card, r) !== 'present').length;
        return {
            ...base,
            card: {
                status: 'available', card_version: card.version, ciphertext: card.ciphertext, nonce: card.nonce,
                kapsel: {
                    encrypted_card_key: mine.encrypted_card_key, key_nonce: mine.key_nonce,
                    x25519_ephemeral: mine.x25519_ephemeral, mlkem_ciphertext: mine.mlkem_ciphertext,
                },
                updated_at: '2026-12-09T20:33:44Z', updated_by_member_uuid: card.updated_by, readers_without_capsule: missing,
                ...this.cardExtra.get(m.uuid),
            },
        };
    }

    private err(code: number, message: string): Obj {
        return { __raw: { content: [{ type: 'text', text: JSON.stringify({ error: true, error_code: code, message }) }], isError: true } };
    }

    private exact(capsules: Obj[]): boolean {
        if (capsules.length !== this.readers.length) return false;
        const seen = new Set<string>();
        for (const c of capsules) {
            const r = this.readers.find(x => x.reader.reader_uuid === c.reader_uuid);
            if (!r || r.reader.key_fp !== c.key_fp || seen.has(String(c.reader_uuid))) return false;
            seen.add(String(c.reader_uuid));
        }
        return true;
    }

    private save(args: Obj): Obj {
        this.beforeSave?.(args);
        const member = String(args.member_uuid);
        const capsules = args.capsules as Obj[];
        if (typeof args.ciphertext !== 'string' || typeof args.nonce !== 'string' || !Array.isArray(capsules)) return this.err(253, 'invalid');
        const m = this.members.find(x => x.uuid === member);
        if (!m || !m.canEdit) return this.err(9, 'Directory operation not permitted');
        const card = this.cards.get(member);
        if ((card?.version ?? 0) !== args.expected_version) return this.err(250, 'Directory card not saved');
        if (!this.exact(capsules)) return this.err(251, 'Directory card not saved');
        const next = (card?.version ?? 0) + 1;
        this.cards.set(member, {
            version: next, ciphertext: args.ciphertext, nonce: args.nonce, updated_by: this.me,
            capsules: new Map(capsules.map(c => [String(c.reader_uuid), c])),
        });
        return { card_version: next };
    }

    private add(args: Obj): Obj {
        const card = this.cards.get(String(args.member_uuid));
        if (!card || card.version !== args.card_version) return this.err(250, 'changed');
        for (const c of args.capsules as Obj[]) {
            const r = this.readers.find(x => x.reader.reader_uuid === c.reader_uuid);
            if (!r || r.reader.key_fp !== c.key_fp || this.capsuleState(card, r) === 'present') return this.err(251, 'readers');
        }
        for (const c of args.capsules as Obj[]) card.capsules.set(String(c.reader_uuid), c);
        return { added: (args.capsules as Obj[]).length };
    }
}
