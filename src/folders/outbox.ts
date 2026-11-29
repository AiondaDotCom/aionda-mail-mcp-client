/** Durable ciphertext-only folder outbox. No master keys or plaintext form fields. */
import {mkdir,open,readFile,rename,unlink} from 'node:fs/promises';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';

export class FolderOutbox {
    constructor(private readonly directory:string) {}
    private async prepare():Promise<void>{await mkdir(this.directory,{recursive:true,mode:0o700});}
    private path(id:string):string{
        if(!/^[0-9a-f-]{36}$/.test(id))throw new Error('Invalid outbox identifier');
        return join(this.directory,id+'.json');
    }
    async load(id:string):Promise<unknown>{
        try{return JSON.parse(await readFile(this.path(id),'utf8'));}
        catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return null;throw error;}
    }
    async save(id:string,value:unknown):Promise<void>{
        await this.prepare();
        const target=this.path(id),temporary=target+'.'+randomUUID()+'.tmp';
        const file=await open(temporary,'wx',0o600);
        try{await file.writeFile(JSON.stringify(value));await file.sync();}
        finally{await file.close();}
        try{await rename(temporary,target);const dir=await open(this.directory,'r');try{await dir.sync();}finally{await dir.close();}}
        catch(error){await unlink(temporary).catch(()=>{});throw error;}
    }
    async locked<T>(id:string,work:()=>Promise<T>):Promise<T>{
        await this.prepare();const lock=this.path(id)+'.lock';
        let file;
        try{file=await open(lock,'wx',0o600);}
        catch(error){
            if((error as NodeJS.ErrnoException).code!=='EEXIST')throw error;
            const pid=Number(await readFile(lock,'utf8'));
            if(!Number.isSafeInteger(pid)||pid<1)throw new Error('Folder outbox lock is incomplete; retry after checking the previous process');
            try{process.kill(pid,0);throw new Error('Folder operation is already running in another request');}
            catch(probe){if((probe as NodeJS.ErrnoException).code!=='ESRCH')throw probe;}
            await unlink(lock);file=await open(lock,'wx',0o600);
        }
        try{await file.writeFile(String(process.pid));await file.sync();await file.close();return await work();}
        finally{await file.close().catch(()=>{});await unlink(lock);}
    }
}
