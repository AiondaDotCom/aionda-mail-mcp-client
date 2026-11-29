import {afterEach,describe,it,expect,vi} from 'vitest';
import {McpDecryptingProxy} from '../src/proxy';
import {FolderTools,FolderServerError} from '../src/folders/tools';
import {OrdnerBauFehler,type BauFehler} from '../src/folders/ordner-schreiben';
import {toolCall,payloadOf} from './helpers/vault';
afterEach(()=>vi.restoreAllMocks());
describe('typed local folder refusals retain API contracts',()=>{
 const cases:Array<[BauFehler,string,Record<string,unknown>]>= [
  ['recht_fehlt','update_folder',{error_code:210,grund:'stufe'}],
  ['recht_fehlt','create_folder',{error_code:210,grund:'stufe'}],
  ['freigabewurzel','update_folder',{error_code:210,grund:'freigabewurzel'}],
  ['eltern_fehlt','create_folder',{error_code:211,rolle:'eltern'}],
  ['eltern_geloescht','update_folder',{error_code:211,rolle:'ordner'}],
  ['nicht_eingerichtet','create_folder',{error_code:223}],
  ['name_fehlt','create_folder',{error_code:8}],
  ['name_ungueltig','update_folder',{error_code:8}],
  ['nichts_geaendert','update_folder',{error_code:8}],
  ['schluessel_fehlt','update_folder',{error_code:'FOLDER_CLIENT_ERROR'}],
 ];
 it.each(cases)('%s from %s',async(reason,tool,expected)=>{
  vi.spyOn(FolderTools.prototype,'execute').mockRejectedValue(new OrdnerBauFehler(reason));
  const p=new McpDecryptingProxy({endpoint:'https://fixture.invalid',apiKey:'test',vaultKey:'',preloadOcr:false});
  const r=await p.handleRequest(toolCall(tool,{}));
  expect(payloadOf(r)).toMatchObject({success:false,...expected});expect(r.result?.isError).toBe(true);
 });
 it('does not classify arbitrary error messages as business refusals',async()=>{
  const execute=vi.spyOn(FolderTools.prototype,'execute').mockRejectedValue(new Error('recht_fehlt'));
  const p=new McpDecryptingProxy({endpoint:'https://fixture.invalid',apiKey:'test',vaultKey:'',preloadOcr:false});
  expect(payloadOf(await p.handleRequest(toolCall('update_folder',{})))).toMatchObject({error_code:'FOLDER_CLIENT_ERROR',message:'recht_fehlt'});
  execute.mockResolvedValue({success:true,uuid:'successful operation'});
  expect(payloadOf(await p.handleRequest(toolCall('update_folder',{})))).toMatchObject({success:true});
  execute.mockRejectedValue(new FolderServerError({success:false,error_code:208,aktuell:{def_version:5}}));
  expect(payloadOf(await p.handleRequest(toolCall('update_folder',{})))).toMatchObject({error_code:208,aktuell:{def_version:5}});
 });
});
