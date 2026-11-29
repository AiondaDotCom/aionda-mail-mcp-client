import {describe,it,expect} from 'vitest';
import {mkdtemp,writeFile,mkdir,readFile,rm,stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {FolderOutbox} from '../src/folders/outbox';
describe('durable outbox file boundaries',()=>{
 it('atomically stores private ciphertext, survives restart, and releases failed work',async()=>{const dir=await mkdtemp(join(tmpdir(),'outbox-test-')),id=randomUUID(),box=new FolderOutbox(dir);try{expect(await box.load(id)).toBeNull();await box.save(id,{ciphertext:'opaque'});expect(await new FolderOutbox(dir).load(id)).toEqual({ciphertext:'opaque'});expect((await stat(join(dir,id+'.json'))).mode&511).toBe(384);await expect(box.locked(id,async()=>{throw Error('failed work');})).rejects.toThrow('failed work');expect(await box.locked(id,async()=>42)).toBe(42);}finally{await rm(dir,{recursive:true,force:true});}});
 it('refuses corrupt data, invalid identifiers, concurrent and incomplete locks; reclaims a dead process lock',async()=>{const dir=await mkdtemp(join(tmpdir(),'outbox-test-')),id=randomUUID(),box=new FolderOutbox(dir),path=join(dir,id+'.json');try{await expect(box.load('../escape')).rejects.toThrow('identifier');await writeFile(path,'bad json');await expect(box.load(id)).rejects.toThrow();await writeFile(path+'.lock',String(process.pid));await expect(box.locked(id,async()=>42)).rejects.toThrow('already running');await writeFile(path+'.lock','');await expect(box.locked(id,async()=>42)).rejects.toThrow('incomplete');await writeFile(path+'.lock','2147483647');expect(await box.locked(id,async()=>42)).toBe(42);await rm(path);await mkdir(path);await expect(box.save(id,{})).rejects.toThrow();}finally{await rm(dir,{recursive:true,force:true});}});
});
