import {describe,it,expect} from 'vitest';
import {createHash} from 'node:crypto';
import {makeVault,utf8,rnd} from './helpers/vault';
import {encryptReason,openEmployeeKeys,reasonInput,auditMailKey} from '../src/folders/supervision';
import {hybridEncapsulate,hybridDecapsulate} from '../src/crypto/hybrid-kem';
import {encryptPhpAesGcm,decryptAesGcm} from '../src/crypto/aes-gcm';
import {toBase64,toHex,fromBase64} from '../src/crypto/encoding';
async function open(blob:string,key:Uint8Array,aad:string){const p=fromBase64(blob);return decryptAesGcm(new Uint8Array([...p.slice(28),...p.slice(12,28)]),key,p.slice(0,12),utf8(aad));}
describe('supervised folder cryptography',()=>{
 it.each(['human','ai'])('opens %s escrow with the employee key and rejects damaged or downgraded material',async kind=>{
  const owner=await makeVault(),employee=await makeVault();const vault=kind==='human'?employee.masterKey:utf8('tmv_test secret with more than thirty two bytes');const master=kind==='human'?vault:new Uint8Array(createHash('sha256').update(vault).digest());
  const kem=await hybridEncapsulate(owner.publicKeys.x25519,owner.publicKeys.mlkem);
  const blob=new Uint8Array([2,...kem.x25519Ciphertext,6,32,...kem.mlKemCiphertext,...await encryptPhpAesGcm(vault,kem.sharedSecret)]);
  const raw=new Uint8Array([...employee.privateKeys.x25519PrivateKey,...employee.privateKeys.mlKemPrivateKey]);
  const data={wrapped_master_key:toBase64(blob),escrow_kind:kind,encrypted_private_key:toHex(await encryptPhpAesGcm(raw,master)),private_key_layout:'php',x25519_public_key:toHex(employee.publicKeys.x25519),mlkem_public_key:toHex(employee.publicKeys.mlkem)};
  expect((await openEmployeeKeys(data,owner.privateKeys)).master).toEqual(master);
  blob[0]=1;await expect(openEmployeeKeys({...data,wrapped_master_key:toBase64(blob)},owner.privateKeys)).rejects.toThrow('Invalid escrow');
  await expect(openEmployeeKeys({...data,escrow_kind:'unknown'},owner.privateKeys)).rejects.toThrow('kind');
  await expect(openEmployeeKeys({...data,encrypted_private_key:toHex(rnd(3228))},owner.privateKeys)).rejects.toThrow();
 });
 it('binds both reason envelopes and plaintext to the company, action and employee',async()=>{
  const archive=await makeVault(),employee=await makeVault();const publicKeys=(v:typeof archive)=>({x25519_pub:toBase64(v.publicKeys.x25519),mlkem_pub:toBase64(v.publicKeys.mlkem)});
  const info={company_uuid:'company',target_kind:'MENSCH',archive_keys:{...publicKeys(archive),fingerprint:createHash('sha3-256').update(archive.publicKeys.x25519).digest('hex')},target_public_keys:publicKeys(employee)};
  const input=reasonInput({kategorie:'VERTRETUNG',text:'A measured test reason'});const result=await encryptReason(info,'employee','SUPERVISION_ACCESS',input);
  for(const [field,recipient,aad] of [['reason_wrapped_key',archive,'aionda-audit-reason-key-v1|company|SUPERVISION_ACCESS'],['reason_wrapped_key_employee',employee,'aionda-audit-reason-key-employee-v1|company|SUPERVISION_ACCESS|employee']] as const){
   const capsule=JSON.parse(Buffer.from(String(result[field]),'base64').toString());const secret=await hybridDecapsulate(fromBase64(capsule.x25519),fromBase64(capsule.mlkem),recipient.privateKeys.x25519PrivateKey,recipient.privateKeys.mlKemPrivateKey);
   const key=await open(capsule.k,secret,aad);expect(new TextDecoder().decode(await open(String(result.reason_ciphertext),key,'aionda-audit-reason-v1|company|SUPERVISION_ACCESS'))).toBe(input.text);
   await expect(open(capsule.k,secret,aad+'wrong')).rejects.toThrow();
  }
  await expect(encryptReason(info,'employee','SUPERVISION_ACCESS',null)).rejects.toThrow('required');
  await expect(encryptReason({...info,archive_keys:{...info.archive_keys,fingerprint:'wrong'}},'employee','SUPERVISION_ACCESS',input)).rejects.toThrow('fingerprint');
  await expect(auditMailKey(info,'audit','mail',employee.masterKey,employee.masterKey)).rejects.toThrow('master');
  expect(()=>reasonInput({kategorie:'VERTRETUNG',text:'short'})).toThrow();
 });
});
