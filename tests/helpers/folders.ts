/** #4f5b6cfc: echte Kreis-Krypto, nur HTTP ist ersetzt. */
import { randomBytes, randomUUID } from 'node:crypto';
import { FolderTools, type FolderToolDependencies } from '../../src/folders/tools';
import { umschlagEigentuemerVerpacken } from '../../src/folders/ordner-krypto';
import { toBase64 } from '../../src/crypto/encoding';
type Obj = Record<string, unknown>;
export async function fixture(handler: (name: string, args: Obj) => Promise<Obj>) {
    const master = randomBytes(32), key = randomBytes(32), circle = randomUUID();
    const envelope = toBase64(await umschlagEigentuemerVerpacken(master, key, circle, 1));
    const calls: Array<{ name: string; args: Obj }> = [];
    const tree: Obj = { success: true, ordner: [], kreise: [{ kreis_uuid: circle, ist_privatkreis: true, eigentuemer:{name:'owner',anzeigename:'Owner'}, freigabe_version:1, schluessel_version: 1, umschlag: { art: 'eigentuemer', schluessel_version: 1, umschlag: envelope } }] };
    const deps: FolderToolDependencies = { masterKey: () => master, privateKeys: () => null, publicKeys: () => null, contentKey: async () => { throw Error('not used'); }, call: async (name, args) => { calls.push({ name, args: structuredClone(args) }); return name === 'get_folder_tree' ? tree : name === 'get_send_status' ? { success: true, bekannt: false } : handler(name, args); } };
    return { tools: new FolderTools(deps), calls, key, circle, deps, tree };
}
