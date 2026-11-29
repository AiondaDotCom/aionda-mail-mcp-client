/** #422e044b: a committed structural move is not completed recipient access. */
import {describe,it,expect} from 'vitest';
import {randomUUID} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fixture} from './helpers/folders';
import {makeVault} from './helpers/vault';
import {FolderTools} from '../src/folders/tools';
import {FolderOutbox} from '../src/folders/outbox';
import {nameVerschluesseln,kDef} from '../src/folders/ordner-krypto';
import {toBase64} from '../src/crypto/encoding';
type Obj=Record<string,unknown>;
async function setup(){
 const uuid=randomUUID(),recipient=await makeVault(),mail=randomUUID(),attachment=randomUUID();
 const changes:Obj[]=[{folder_uuid:uuid,empfaenger:'reader',nachher_stufe:'readonly'}];
 const state={fail:false,revoked:false,invalid:false,missingKeys:false,committed:false,rekey:false};
 const saved=new Map<string,Obj>();
 const f=await fixture(async(name,args)=>{
  if(name==='preview_move_folder')return {success:true,vorschau:changes,vorschau_stand:'token'};
  if(name==='get_recipient_keys')return state.missingKeys?{success:false,error_code:59}:{success:true,x25519_public_key:toBase64(recipient.publicKeys.x25519),mlkem_public_key:toBase64(recipient.publicKeys.mlkem)};
  if(name==='move_folder'){
   if(state.rekey){state.rekey=false;const r={success:false,error_code:222,fehlt:[{art:'definition',folder_uuid:uuid,kreis_uuid:f.circle,schluessel_version:1,def_version:2}]};saved.set(String(args.sendekennung),r);return r;}
   state.committed=true;const r={success:true,uuid,ordner:[uuid],kapseln_ausstehend:0};saved.set(String(args.sendekennung),r);return r;
  }
  if(name==='list_folders')return {success:true,shared_folders:{outgoing:state.revoked?[]:[{folder_uuid:uuid,recipient_username:'reader'}]}};
  if(name==='get_folder_mail_index')return {success:true,total:1,uuids:[mail]};
  if(name==='read_email')return {success:true,uuid:mail,attachments:[{uuid:attachment,wrapped_ephemeral_key:'fixture'}]};
  if(name==='store_folder_mail_keys'){if(state.fail)throw Error('interrupted after move');return {success:true,stored:state.invalid?0:1};}
  throw Error(name);
 });
 const call=f.deps.call;
 f.deps.call=async(name,args)=>{
  if(name==='get_send_status'){
   f.calls.push({name,args:structuredClone(args)});const result=saved.get(String(args.sendekennung));
   return result?{success:true,bekannt:true,befehl:'vault_folder_move',status:'fest',ergebnis:result}:{success:true,bekannt:false};
  }
  return call(name,args);
 };
 (f.tree.ordner as Obj[]).push({uuid,parent_uuid:randomUUID(),kreis_uuid:f.circle,def_version:1,struct_version:1,zustand:'aktiv',ich_bin_eigentuemer:true,eigentuemer:{name:'owner'},definition:{name_ct:await nameVerschluesseln(kDef(f.key,f.circle,1),'Private source',uuid,f.circle,1,1),name_def_version:1,felder_def_version:1,felder_ct:null,kreis_uuid:f.circle,kreis_schluessel_version:1}});
 f.deps.contentKey=async(_mail,att)=>new Uint8Array(32).fill(att?2:1);
 return {...f,state,changes,uuid,recipient,mail,attachment,saved,args:{folder_uuid:uuid,ziel_parent_uuid:null,vorschau_stand:'token'}};
}
describe('durable move recipient follow-up',()=>{
 it.each(['original','returned'])('persists capsules and resumes the %s ID after rekey without another move',async resume=>{
  const f=await setup(),dir=await mkdtemp(join(tmpdir(),'move-outbox-'));f.deps.outbox=new FolderOutbox(dir);f.state.rekey=true;f.state.fail=true;
  const id=randomUUID();try{
   const result=await new FolderTools(f.deps).execute('move_folder',{...f.args,sendekennung:id});
   expect(result).toMatchObject({success:false,nacharbeit_erforderlich:true,error_code:11});
   const writes=f.calls.filter(c=>c.name==='move_folder');expect(writes).toHaveLength(2);
   expect((writes[0].args.paket as Obj).kapseln).toEqual((writes[1].args.paket as Obj).kapseln);
   const disk=await readFile(join(dir,id+'.json'),'utf8');expect(disk).not.toContain('Private source');expect(disk).not.toContain(toBase64(f.deps.masterKey()!));
   const pending=JSON.parse(disk);expect(pending.moveResult.success).toBe(true);expect(pending.moveCapsules).toHaveLength(1);
   const fresh=new FolderTools(f.deps),before=f.calls.length;
   expect(await fresh.execute('get_send_status',{sendekennung:id})).toMatchObject({success:false,error_code:225,nacharbeit_erforderlich:true});
   expect(f.calls.slice(before).map(c=>c.name)).toEqual(['get_send_status']);
   f.state.fail=false;expect(await fresh.execute('move_folder',{sendekennung:resume==='original'?id:result.sendekennung})).toMatchObject({success:true});
   expect(f.calls.filter(c=>c.name==='move_folder')).toHaveLength(2);
   expect(await fresh.execute('get_send_status',{sendekennung:id})).not.toHaveProperty('nacharbeit_erforderlich');
   const uploads=f.calls.filter(c=>c.name==='store_folder_mail_keys');expect(uploads).toHaveLength(2);expect(((uploads[1].args.keys as Obj[])[0].attachment_keys as Obj[])[0].attachment_uuid).toBe(f.attachment);
  }finally{await rm(dir,{recursive:true,force:true});}
 });
 it('recovers a lost structural response from the ledger without sending the move again',async()=>{
  const f=await setup(),dir=await mkdtemp(join(tmpdir(),'move-lost-'));f.deps.outbox=new FolderOutbox(dir);
  const call=f.deps.call;let lost=true;f.deps.call=async(name,args)=>{const result=await call(name,args);if(name==='move_folder'&&lost){lost=false;throw Error('response lost after commit');}return result;};
  const id=randomUUID();try{
   expect(await new FolderTools(f.deps).execute('move_folder',{...f.args,sendekennung:id})).toMatchObject({success:false,error_code:11});
   expect(await new FolderTools(f.deps).execute('move_folder',{sendekennung:id})).toMatchObject({success:true});
   expect(f.calls.filter(c=>c.name==='move_folder')).toHaveLength(1);
  }finally{await rm(dir,{recursive:true,force:true});}
 });
 it('uses only actual post-move recipients and deduplicates before writing',async()=>{
  const f=await setup();f.changes.push({...f.changes[0]},{folder_uuid:f.uuid,empfaenger:'revoked',nachher_stufe:null});
  expect((await f.tools.execute('move_folder',f.args)).success).toBe(true);
  const packet=f.calls.find(c=>c.name==='move_folder')!.args.paket as Obj;
  expect((packet.kapseln as Obj[]).map(c=>c.empfaenger)).toEqual(['reader']);expect(f.calls.filter(c=>c.name==='get_recipient_keys')).toHaveLength(1);
 });
 it('refuses unavailable keys and invalid levels before any structural write',async()=>{
  const f=await setup();f.state.missingKeys=true;await expect(f.tools.execute('move_folder',f.args)).rejects.toThrow();expect(f.calls.some(c=>c.name==='move_folder')).toBe(false);
  f.state.missingKeys=false;f.changes[0].nachher_stufe='invented';await expect(f.tools.execute('move_folder',f.args)).rejects.toThrow('level');expect(f.calls.some(c=>c.name==='move_folder')).toBe(false);
 });
 it('does not complete on a partial upload or a revoked recipient',async()=>{
  for(const key of ['invalid','revoked'] as const){const f=await setup();f.state[key]=true;const r=await f.tools.execute('move_folder',f.args);expect(r).toMatchObject({success:false,nacharbeit_erforderlich:true});expect(f.state.committed).toBe(true);}
 });
 it('refuses success from a fixed ledger when the durable recipient plan is missing',async()=>{
  const f=await setup(),id=randomUUID();f.saved.set(id,{success:true,uuid:f.uuid});expect(await f.tools.execute('move_folder',{sendekennung:id})).toMatchObject({success:false,error_code:225,nacharbeit_erforderlich:true});expect(f.calls.map(c=>c.name)).toEqual(['get_send_status']);
 });
});
