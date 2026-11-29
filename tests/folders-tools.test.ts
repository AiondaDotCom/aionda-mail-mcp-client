/** #4f5b6cfc: echte Kreis-Krypto, nur HTTP ist ersetzt. */
import { describe, it, expect } from 'vitest';
import { randomBytes, randomUUID } from 'node:crypto';
import { FolderTools, type FolderToolDependencies } from '../src/folders/tools';
import { umschlagEigentuemerVerpacken, nameEntschluesseln, felderEntschluesseln, kDef } from '../src/folders/ordner-krypto';
import { toBase64 } from '../src/crypto/encoding';
type Obj = Record<string, unknown>;
import {fixture} from './helpers/folders';
describe('folder write retry and encryption', () => {
    it('keeps exact ciphertext and UUID after a lost response, and rejects a changed request', async () => {
        let attempt = 0; const f = await fixture(async () => { if (attempt++ === 0) throw Error('socket closed after commit'); return { success: true }; });
        const args = { name: 'Steuer 💡', beschreibung: 'Nicht zum Server', hier: '', bewusst_leer: ['hier'] };
        const first = await f.tools.execute('create_folder', args);
        expect(first).toMatchObject({ success: false, error_code: 11, status: 'ungewiss' }); expect(first.sendekennung).toMatch(/^[0-9a-f-]{36}$/);
        const second = await f.tools.execute('create_folder', { ...args, sendekennung: first.sendekennung }); expect(second.success).toBe(true);
        const writes = f.calls.filter(c => c.name === 'create_folder'); expect(writes).toHaveLength(2); expect(writes[0]).toEqual(writes[1]);
        const wire = writes[0].args, d = wire.definition as Obj, uuid = String(wire.folder_uuid), kd = kDef(f.key, f.circle, 1);
        expect(JSON.stringify(wire)).not.toContain(args.name); expect(JSON.stringify(wire)).not.toContain(args.beschreibung);
        expect(await nameEntschluesseln(kd, String(d.name_ct), uuid, f.circle, 1, 1)).toBe(args.name);
        expect(await felderEntschluesseln(kd, String(d.felder_ct), uuid, f.circle, 1, 1)).toMatchObject({ beschreibung: args.beschreibung, bewusst_leer: ['hier'] });
        expect(await f.tools.execute('create_folder', { ...args, name: 'Anders', sendekennung: first.sendekennung })).toMatchObject({ success: false, error_code: 224 });
        expect(f.calls.filter(c => c.name === 'create_folder')).toHaveLength(2);
    });
    it('requires a master key and never sends plaintext when locked', async () => {
        const f = await fixture(async () => ({ success: true })); f.deps.masterKey = () => null;
        await expect(f.tools.execute('create_folder', { name: 'Privat' })).rejects.toThrow('Vault locked'); expect(f.calls).toHaveLength(0);
    });
    it('loads explicit inheritance roots before creating the package', async () => {
        const root = randomUUID(); const f = await fixture(async (name) => name === 'get_folder_circle_work' ? { success: true, aufgaben: [], kreise: [], anzahl: 0, anzahl_spaeter: 0 } : { success: true });
        const confirmations = [{ folder_uuid: root, vorschau_stand: 'reviewed-version' }];
        await f.tools.execute('setup_folder_circles', { vererbung_bestaetigen: confirmations });
        expect(f.calls.find(c => c.name === 'get_folder_circle_work')?.args).toEqual({ vererbung_bestaetigen: [root] });
        expect(f.calls.find(c => c.name === 'setup_folder_circles')?.args.vererbung_bestaetigen).toEqual(confirmations);
    });
});

describe('historical owner definition keys', () => {
    it('opens the old definition after rotation in a fresh client without replacing the write key', async () => {
        const { entschluessleOrdnerbaum } = await import('../src/folders/ordner-baum');
        const { nameVerschluesseln, felderVerschluesseln, leereFelder } = await import('../src/folders/ordner-krypto');
        const master = randomBytes(32), oldKey = randomBytes(32), currentKey = randomBytes(32), circle = randomUUID(), folder = randomUUID();
        const oldEnvelope = { art: 'eigentuemer' as const, empfaenger: 'owner', schluessel_version: 1, umschlag: toBase64(await umschlagEigentuemerVerpacken(master, oldKey, circle, 1)), x25519_ephemeral: null, mlkem_ciphertext: null };
        const currentEnvelope = { ...oldEnvelope, schluessel_version: 2, umschlag: toBase64(await umschlagEigentuemerVerpacken(master, currentKey, circle, 2)) };
        const kd = kDef(oldKey, circle, 1), fields = { ...leereFelder(), beschreibung: 'Historischer Inhalt' };
        const raw = { kreise: [{ kreis_uuid: circle, ist_privatkreis: false, schluessel_version: 2, umschlag: currentEnvelope, historische_umschlaege: [oldEnvelope] }], ordner: [{ uuid: folder, def_version: 1, zustand: 'geloescht', ich_bin_eigentuemer: true, definition: { kreis_uuid: circle, kreis_schluessel_version: 1, name_def_version: 1, felder_def_version: 1, name_ct: await nameVerschluesseln(kd, 'Alt', folder, circle, 1, 1), felder_ct: await felderVerschluesseln(kd, fields, folder, circle, 1, 1) } }], offene_arbeit_anzahl: 0 };
        const source = { masterKey: async () => master, privateSchluessel: async () => null, legacyName: async () => { throw Error('not used'); } };
        const tree = await entschluessleOrdnerbaum(raw as unknown as Parameters<typeof entschluessleOrdnerbaum>[0], source);
        expect(tree.ordner[0].definition?.felder).toEqual(fields);
        expect(tree.kreisSchluessel.get(circle)?.version).toBe(2); expect(tree.kreisSchluessel.get(circle)?.k).toEqual(new Uint8Array(currentKey));
        const broken = structuredClone(raw); broken.kreise[0].historische_umschlaege = [];
        expect((await entschluessleOrdnerbaum(broken as unknown as Parameters<typeof entschluessleOrdnerbaum>[0], source)).ordner[0].definition?.felder).toBeNull();
    });
});

describe('large setup packages',()=>{
 it('uploads complete ciphertext chunks before committing and repeats identical chunks after a lost response',async()=>{
  const {nameVerschluesseln,felderVerschluesseln,leereFelder}=await import('../src/folders/ordner-krypto');
  const {createHash}=await import('node:crypto');
  const master=randomBytes(32),key=randomBytes(32),circle=randomUUID();
  const envelope=toBase64(await umschlagEigentuemerVerpacken(master,key,circle,1));
  const fields={...leereFelder(),beschreibung:'Vertraulich '.repeat(350)},kd=kDef(key,circle,1);
  const ordner:Obj[]=[],aufgaben:Obj[]=[];
  for(let i=0;i<210;i++){
   const uuid=randomUUID(),name=`Ordner ${i}`;
   ordner.push({uuid,parent_uuid:null,kreis_uuid:circle,ich_bin_eigentuemer:true,def_version:1,zustand:'aktiv',definition:{name_ct:await nameVerschluesseln(kd,name,uuid,circle,1,1),felder_ct:await felderVerschluesseln(kd,fields,uuid,circle,1,1),name_def_version:1,felder_def_version:1,kreis_uuid:circle,kreis_schluessel_version:1}});
   aufgaben.push({aufgabe:'definition_fehlt',folder_uuid:uuid,ist_privatkreis:true,wurzel_folder_uuid:null,kreis_uuid:circle,schluessel_version:1,def_version:2});
  }
  const calls:Array<{name:string;args:Obj}>=[];let attempt=0;
  const {mkdtemp,readFile,stat,rm}=await import('node:fs/promises');
  const {tmpdir}=await import('node:os');const {join}=await import('node:path');
  const {FolderOutbox}=await import('../src/folders/outbox');
  const directory=await mkdtemp(join(tmpdir(),'folder-outbox-'));
  const dependencies:FolderToolDependencies={outbox:new FolderOutbox(directory),masterKey:()=>master,privateKeys:()=>null,publicKeys:()=>null,contentKey:async()=>{throw Error('not used');},call:async(name,args)=>{
   calls.push({name,args:structuredClone(args)});
   if(name==='get_folder_tree')return {success:true,ordner,kreise:[{kreis_uuid:circle,ist_privatkreis:true,schluessel_version:1,umschlag:{art:'eigentuemer',schluessel_version:1,umschlag:envelope}}]};
   if(name==='get_folder_circle_work')return {success:true,aufgaben,kreise:[{kreis_uuid:circle,ist_privatkreis:true,wurzel_folder_uuid:null,eingerichtet:true,schluessel_version:1,mitglieder:[]}],anzahl:aufgaben.length,anzahl_spaeter:0};
   if(name==='upload_folder_part'&&args.teil_nr===2&&attempt++===0)throw Error('upload interrupted after first part');
   return {success:true};
  }};
  const tools=new FolderTools(dependencies);
  try{
  const first=await tools.execute('setup_folder_circles',{});expect(first.status).toBe('ungewiss');
  const before=calls.filter(c=>c.name==='upload_folder_part');expect(before.length).toBeGreaterThan(1);
  for(const c of before){const bytes=Buffer.from(String(c.args.daten),'base64');expect(bytes.length).toBeLessThanOrEqual(1048576);expect(createHash('sha256').update(bytes).digest('hex')).toBe(c.args.teil_hash);expect(c.args.befehl).toBe('vault_kreis_einrichten');}
  const packed=Buffer.concat(before.map(c=>Buffer.from(String(c.args.daten),'base64'))).toString();
  expect(packed).not.toContain('Vertraulich');expect(JSON.parse(packed).paket.definitionen).toHaveLength(210);
  expect(calls.filter(c=>c.name==='setup_folder_circles')).toHaveLength(0);
  const stored=await readFile(join(directory,first.sendekennung+'.json'),'utf8');
  expect(stored).not.toContain('Vertraulich');expect(stored).not.toContain(master.toString('hex'));
  expect((await stat(join(directory,first.sendekennung+'.json'))).mode&0o777).toBe(0o600);
  const restarted=new FolderTools(dependencies);
  expect((await restarted.execute('setup_folder_circles',{sendekennung:first.sendekennung,vererbung_bestaetigen:['changed']})).error_code).toBe(224);
  expect((await restarted.execute('create_folder',{sendekennung:first.sendekennung})).error_code).toBe(224);
  expect((await restarted.execute('setup_folder_circles',{sendekennung:first.sendekennung,employee_uuid:randomUUID()})).error_code).toBe(224);
  expect((await restarted.execute('setup_folder_circles',{sendekennung:first.sendekennung})).success).toBe(true);
  expect(calls.filter(c=>c.name==='upload_folder_part').slice(before.length)).toEqual(before);
  }finally{await rm(directory,{recursive:true,force:true});}
 },20000);
});

describe('restore access confirmation',()=>{
 it('returns actual recipients before sending and requires the current preview token',async()=>{
  let version='a'.repeat(64);const uuid=randomUUID();
  const preview=()=>({success:true,vorschau:[{folder_uuid:uuid,empfaenger:'guest',anzeigename:'Guest',stufe:'readonly'}],vorschau_stand:version});
  const f=await fixture(async name=>name==='preview_restore_folder'?preview():{success:true});
  (f.tree.ordner as Obj[]).push({uuid,parent_uuid:null,kreis_uuid:f.circle,def_version:0,struct_version:3,zustand:'geloescht',ich_bin_eigentuemer:true,definition:null});
  const args={quelle:'geloescht',auswahl:[{art:'ordner',uuid}],ziel:{modus:'urspruenglich'},freigaben:'wiederbeleben'};
  expect(await f.tools.execute('preview_restore_folder',args)).toEqual(preview());
  const refusal=await f.tools.execute('restore_folder',args);expect(refusal.error_code).toBe('FOLDER_CONFIRMATION_REQUIRED');
  expect(f.calls.filter(c=>c.name==='restore_folder')).toHaveLength(0);
  version='b'.repeat(64);
  expect((await f.tools.execute('restore_folder',{...args,vorschau_stand:refusal.vorschau_stand})).error_code).toBe('FOLDER_CONFIRMATION_REQUIRED');
  expect(f.calls.filter(c=>c.name==='restore_folder')).toHaveLength(0);
  expect((await f.tools.execute('restore_folder',{...args,vorschau_stand:version})).success).toBe(true);
  const writes=f.calls.filter(c=>c.name==='restore_folder');expect(writes).toHaveLength(1);expect(writes[0].args.vorschau_stand).toBe(version);
 });
});


describe('durable share continuation',()=>{
 it('keeps status reads read-only, resumes stored recipients after restart, and reports incomplete uploads',async()=>{
  const folder=randomUUID(),mail=randomUUID(),id=randomUUID(),master=randomBytes(32),contentKey=randomBytes(32);
  const calls:Array<{name:string;args:Obj}>=[];let fail=true;
  const result={success:true,aktion:'erteilen',mail_schluessel:{person:'original-recipient',ordner:[folder]}};
  const deps:FolderToolDependencies={masterKey:()=>master,privateKeys:()=>null,publicKeys:()=>null,contentKey:async()=>contentKey,call:async(name,args)=>{
   calls.push({name,args});
   if(name==='get_send_status')return {success:true,bekannt:true,befehl:'vault_folder_share_v2',status:'fest',ergebnis:result};
   if(name==='get_folder_mail_index')return {success:true,total:1,uuids:[mail]};
   if(name==='read_email')return {success:true,uuid:mail};
   if(name==='store_folder_mail_keys'){if(fail)throw Error('offline');return {success:true,stored:1};}
   throw Error('Unexpected '+name);
  }};
  const tools=new FolderTools(deps);
  expect((await tools.execute('get_send_status',{sendekennung:id})).status).toBe('fest');
  expect(calls.map(c=>c.name)).toEqual(['get_send_status']);
  expect(await tools.execute('share_folder',{sendekennung:id,person:'changed-input'})).toMatchObject({success:false,error_code:224,sendekennung:id});
  expect(await tools.execute('create_folder',{sendekennung:id})).toMatchObject({success:false,error_code:224});
  expect(await tools.execute('revoke_share',{sendekennung:id})).toMatchObject({success:false,error_code:224});
  expect(await tools.execute('share_folder',{sendekennung:id})).toMatchObject({success:false,error_code:11,sendekennung:id});
  fail=false;
  expect(await new FolderTools(deps).execute('share_folder',{sendekennung:id})).toMatchObject({success:true,sendekennung_bekannt:true});
  expect(calls.filter(c=>c.name==='share_folder')).toHaveLength(0);
  const writes=calls.filter(c=>c.name==='store_folder_mail_keys');expect(writes).toHaveLength(2);
  for(const write of writes)expect(write.args).toMatchObject({folder_uuid:folder,recipient_username:'original-recipient'});
 });
});

describe('move recipient confirmation',()=>{
 it('requires confirmation of actual level changes and binds it to the write',async()=>{
  const {nameVerschluesseln}=await import('../src/folders/ordner-krypto');
  const uuid=randomUUID(),parent=randomUUID();let version='a'.repeat(64);
  const preview=()=>({success:true,vorschau:[{folder_uuid:uuid,empfaenger:'reader',anzeigename:'Reader',vorher_stufe:'readonly',nachher_stufe:'vollzugriff'}],vorschau_stand:version});
  const {makeVault}=await import('./helpers/vault');
  const recipient=await makeVault();
  const f=await fixture(async name=>name==='preview_move_folder'?preview():name==='get_recipient_keys'?{success:true,x25519_public_key:toBase64(recipient.publicKeys.x25519),mlkem_public_key:toBase64(recipient.publicKeys.mlkem)}:name==='list_folders'?{success:true,shared_folders:{outgoing:[{folder_uuid:uuid,recipient_username:'reader'}]}}:name==='get_folder_mail_index'?{success:true,total:0,uuids:[]}:{success:true});
  (f.tree.ordner as Obj[]).push({uuid,parent_uuid:parent,kreis_uuid:f.circle,def_version:1,struct_version:3,zustand:'aktiv',ich_bin_eigentuemer:true,eigentuemer:{name:'owner',anzeigename:'Owner'},definition:{name_ct:await nameVerschluesseln(kDef(f.key,f.circle,1),'Quelle',uuid,f.circle,1,1),name_def_version:1,felder_def_version:1,felder_ct:null,kreis_uuid:f.circle,kreis_schluessel_version:1}});
  const args={folder_uuid:uuid,ziel_parent_uuid:null};
  expect(await f.tools.execute('preview_move_folder',args)).toEqual(preview());
  const refusal=await f.tools.execute('move_folder',args);expect(refusal.error_code).toBe('FOLDER_CONFIRMATION_REQUIRED');
  expect(f.calls.filter(c=>c.name==='move_folder')).toHaveLength(0);
  version='b'.repeat(64);
  expect((await f.tools.execute('move_folder',{...args,vorschau_stand:refusal.vorschau_stand})).error_code).toBe('FOLDER_CONFIRMATION_REQUIRED');
  expect(f.calls.filter(c=>c.name==='move_folder')).toHaveLength(0);
  expect((await f.tools.execute('move_folder',{...args,vorschau_stand:version})).success).toBe(true);
  const writes=f.calls.filter(c=>c.name==='move_folder');expect(writes).toHaveLength(1);expect(writes[0].args.vorschau_stand).toBe(version);
 });
});

describe('runtime normalization guard',()=>{
 it('refuses every blind-index write on an incompatible runtime and permits the measured runtime',async()=>{
  const {blindIndex,setzeSelbsttestFuerTests}=await import('../src/folders/ordner-krypto');
  const key=randomBytes(32);
  try{
   setzeSelbsttestFuerTests({ok:false,faelle:1,abweichend:1});
   expect(()=>blindIndex(key,null,'Name')).toThrow('Unicode 16');
  }finally{setzeSelbsttestFuerTests(null);}
  expect(blindIndex(key,null,'Name')).toHaveLength(32);
 });
});

describe('pending circle rotation',()=>{
 it('rotates the requested current key, preserving readable fields and leaving historical keys alone',async()=>{
  const {nameVerschluesseln,felderVerschluesseln,leereFelder,umschlagEigentuemerOeffnen}=await import('../src/folders/ordner-krypto');
  const folder=randomUUID();let work:Obj={};
  const f=await fixture(async name=>name==='get_folder_circle_work'?work:{success:true});
  const fields={...leereFelder(),beschreibung:'Preserve this'};
  const kd=kDef(f.key,f.circle,1);
  (f.tree.kreise as Obj[])[0].rotation_faellig=true;
  (f.tree.ordner as Obj[]).push({uuid:folder,parent_uuid:null,kreis_uuid:f.circle,ich_bin_eigentuemer:true,def_version:1,struct_version:1,zustand:'aktiv',eigentuemer:{name:'owner',anzeigename:'Owner'},definition:{name_ct:await nameVerschluesseln(kd,'Original',folder,f.circle,1,1),felder_ct:await felderVerschluesseln(kd,fields,folder,f.circle,1,1),name_def_version:1,felder_def_version:1,kreis_uuid:f.circle,kreis_schluessel_version:1}});
  work={success:true,anzahl:2,anzahl_spaeter:0,kreise:[{kreis_uuid:f.circle,ist_privatkreis:true,wurzel_folder_uuid:null,eingerichtet:true,schluessel_version:2,mitglieder:[{name:'owner',anzeigename:'Owner',rolle:'eigentuemer',schluessel_fp:null}]}],aufgaben:[{aufgabe:'umschlag_fehlt',kreis_uuid:f.circle,ist_privatkreis:true,wurzel_folder_uuid:null,schluessel_version:2,empfaenger:'owner',rolle:'eigentuemer'},{aufgabe:'definition_fehlt',folder_uuid:folder,kreis_uuid:f.circle,ist_privatkreis:true,wurzel_folder_uuid:null,schluessel_version:2,def_version:2}]};
  expect((await f.tools.execute('setup_folder_circles',{})).success).toBe(true);
  expect(f.calls.find(c=>c.name==='get_folder_circle_work')?.args.rotieren).toEqual([f.circle]);
  const wire=f.calls.find(c=>c.name==='setup_folder_circles')!.args;
  expect(wire.rotieren).toEqual([f.circle]);const packet=wire.paket as Obj;
  const envelope=(packet.umschlaege as Obj[])[0];
  const newKey=await umschlagEigentuemerOeffnen(f.deps.masterKey()!,Buffer.from(String(envelope.umschlag),'base64'),f.circle,2);
  expect(newKey).not.toEqual(f.key);
  const definition=(packet.definitionen as Obj[])[0];
  expect(await felderEntschluesseln(kDef(newKey,f.circle,2),String(definition.felder_ct),folder,f.circle,2,2)).toEqual(fields);
  expect(await nameEntschluesseln(kDef(newKey,f.circle,2),String(definition.name_ct),folder,f.circle,2,2)).toBe('Original');
 });
});

describe('copy destination preview',()=>{
 it('uses distinct actual definition and root-index circles and requires recipient confirmation',async()=>{
  const {nameVerschluesseln,felderVerschluesseln,leereFelder,blindIndex,kIdx}=await import('../src/folders/ordner-krypto');
  const source=randomUUID(),target=randomUUID(),parentCircle=randomUUID(),parentKey=randomBytes(32),token='c'.repeat(64);
  const {makeVault}=await import('./helpers/vault');const recipient=await makeVault();
  let preview:Obj={};
  const f=await fixture(async name=>name==='preview_copy_folder'?preview:name==='get_folder_mail_index'?{success:true,total:0,uuids:[]}:name==='copy_folder_to_own'?{success:false,error_code:225}:name==='get_recipient_keys'?{success:true,x25519_public_key:toBase64(recipient.publicKeys.x25519),mlkem_public_key:toBase64(recipient.publicKeys.mlkem)}:{success:true});
  f.deps.publicKeys=()=>({x25519:randomBytes(32),mlkem:randomBytes(1568)});
  const master=f.deps.masterKey()!;
  (f.tree.kreise as Obj[]).push({kreis_uuid:parentCircle,ist_privatkreis:false,wurzel_folder_uuid:target,schluessel_version:1,freigabe_version:4,umschlag:{art:'eigentuemer',schluessel_version:1,umschlag:toBase64(await umschlagEigentuemerVerpacken(master,parentKey,parentCircle,1))}});
  const fields={...leereFelder(),beschreibung:'Copy description'};
  for(const [uuid,circle,key,name] of [[source,f.circle,f.key,'Source'],[target,parentCircle,parentKey,'Target']] as const){
   (f.tree.ordner as Obj[]).push({uuid,parent_uuid:null,kreis_uuid:circle,def_version:1,struct_version:1,ich_bin_eigentuemer:true,zustand:'aktiv',eigentuemer:{name:'owner',anzeigename:'Owner'},definition:{kreis_uuid:circle,kreis_schluessel_version:1,name_def_version:1,felder_def_version:1,name_ct:await nameVerschluesseln(kDef(key,circle,1),name,uuid,circle,1,1),felder_ct:await felderVerschluesseln(kDef(key,circle,1),fields,uuid,circle,1,1)}});
  }
  preview={success:true,kreis_uuid:f.circle,kreis_schluessel_version:1,freigabe_version:1,eltern_kreis_uuid:parentCircle,eltern_kreis_schluessel_version:1,quelle_ordner:[source],zugriff:[{name:'guest',stufe:'readonly'}],vorschau_stand:token};
  const args={quelle_folder_uuid:source,ziel_parent_uuid:target};
  expect((await f.tools.execute('copy_folder_to_own',args)).error_code).toBe('FOLDER_CONFIRMATION_REQUIRED');
  expect(f.calls.filter(c=>c.name==='upload_folder_part')).toHaveLength(0);
  expect((await f.tools.execute('copy_folder_to_own',{...args,vorschau_stand:token})).error_code).toBe(225);
  const upload=f.calls.find(c=>c.name==='upload_folder_part')!;
  const [header,row]=Buffer.from(String(upload.args.daten),'base64').toString().split('\n').map(line=>JSON.parse(line));
  const {decryptSharedFolderKey}=await import('../src/crypto/shared-folder-key');const {deriveFolderKey}=await import('../src/crypto/key-derivation');const capsule=row.kapseln[0];expect(capsule.empfaenger).toBe('guest');expect(await decryptSharedFolderKey(capsule.encrypted_folder_key,capsule.x25519_ephemeral,capsule.mlkem_ciphertext,capsule.key_nonce,recipient.privateKeys)).toEqual(await deriveFolderKey(master,row.neue_uuid));
  expect(header.vorschau_stand).toBe(token);expect(row.definition.kreis_uuid).toBe(f.circle);expect(row.name_index.kreis_uuid).toBe(parentCircle);
  expect(row.name_index.wert).toBe(toBase64(blindIndex(kIdx(parentKey,parentCircle,1),target,'Source')));
  expect(await felderEntschluesseln(kDef(f.key,f.circle,1),row.definition.felder_ct,row.neue_uuid,f.circle,1,1)).toEqual(fields);
 });
});
