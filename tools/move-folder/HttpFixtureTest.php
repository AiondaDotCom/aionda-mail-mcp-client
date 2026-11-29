<?php
namespace TrashMail;
use PHPUnit\Framework\TestCase;
use TrashMail\Api\Services\Vault\HybridKemService;
require_once '/var/www/trashmail/tests/includes/classes/Api/Controllers/OrdnerV2Pruefstand.php';
require_once '/var/www/trashmail/tests/includes/classes/Api/Controllers/OrdnerKopierPruefstand.php';
final class MoveFolderHttpFixtureTest extends TestCase {
 use OrdnerKopierPruefstand;
 use OrdnerV2Pruefstand {tearDown as baseTearDown;}
 private string $dir='/tmp/mcp-move-';
 protected function tearDown():void {foreach($this->k as $id)$this->db->execute('DELETE FROM mail_access_tokens WHERE account_id=?',['i',$id]);$this->baseTearDown();}
 private function publish(string $name,array $data):void {file_put_contents($this->dir.$name.'.json',json_encode($data));chmod($this->dir.$name.'.json',0600);}
 public function testLiveClient():void {
  $accounts=[];$kem=new HybridKemService();
  foreach(['eig','q','r'] as $role){
   $this->assertTrue($this->db->execute('UPDATE enterprise_employee SET mcp_enabled=1 WHERE account_id=?',['i',$this->k[$role]]));
   $keys=$kem->generateKeypair();$this->assertTrue($keys['success']);
   $this->assertTrue($this->db->execute('UPDATE vault_config SET x25519_public_key=?,mlkem_public_key=? WHERE account_id=?',['ssi',base64_decode($keys['x25519PublicKey']),base64_decode($keys['mlkemPublicKey']),$this->k[$role]]));
   $token='tmpat_'.rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
   $this->assertTrue($this->db->execute('INSERT INTO mail_access_tokens(account_id,token_hash,token_prefix,name)VALUES(?,?,?,?)',['isss',$this->k[$role],hash('sha256',$token),'sakt','Shared attachment isolated HTTP']));
   $accounts[$role]=['name'=>$this->n[$role],'token'=>$token,'keys'=>$keys,'master'=>base64_encode(random_bytes(32))];
  }
  $mail=null;$att=null;$savedNonce=null;
  $this->publish('fixture',['accounts'=>$accounts]);
  $end=microtime(true)+180;
  while(!file_exists($this->dir.'result.json')&&microtime(true)<$end){
   if(file_exists($this->dir.'request.json')){
    $r=json_decode(file_get_contents($this->dir.'request.json'),true);unlink($this->dir.'request.json');
    if($r['action']==='seed'){
     $this->o['W']=$r['folder'];$this->assertSame($this->k['eig'],(int)$this->zeile('SELECT account_id FROM vault_folders WHERE uuid=?',['s',$this->o['W']])['account_id']);
     $mail=$this->mail('shared-attachment-live','W','eig',1);$att=$this->zeile('SELECT uuid FROM vault_attachments WHERE email_id=(SELECT id FROM vault_emails WHERE uuid=?)',['s',$mail])['uuid'];
     foreach(['vault_emails'=>'mail','vault_attachments'=>'attachment'] as $table=>$kind){
      $set=[];$p=[''];foreach($r[$kind] as $column=>$value){$this->assertMatchesRegularExpression('/^(encrypted_(subject|from|to|body|filename|content|mimetype)|wrapped_ephemeral_key)$/',$column);$set[]=$column.'=?';$p[0].='s';$p[]=base64_decode($value);}
      $p[0].='s';$p[]=$kind==='mail'?$mail:$att;
      $this->assertTrue($this->db->execute('UPDATE '.$table.' SET '.implode(',',$set).",field_layout='php_nonce_tag_ct' WHERE uuid=?",$p));
     }
    }elseif($r['action']==='revoke'){$this->assertTrue($this->db->execute('UPDATE vault_shared_folders SET revoked_at=NOW() WHERE folder_uuid=?',['s',$r['folder']??$this->o['W']]));}
    elseif($r['action']==='purge'){$this->assertTrue($this->db->execute('UPDATE vault_emails SET is_deleted=2 WHERE uuid=?',['s',$r['mail']??$mail]));}
    elseif($r['action']==='corrupt'){$savedNonce=$this->zeile('SELECT key_nonce FROM vault_shared_attachment_keys WHERE attachment_uuid=?',['s',$r['attachment']])['key_nonce'];$this->assertTrue($this->db->execute('UPDATE vault_shared_attachment_keys SET key_nonce=? WHERE attachment_uuid=?',['ss',random_bytes(12),$r['attachment']]));}
    elseif($r['action']==='restore_nonce'){$this->assertTrue($this->db->execute('UPDATE vault_shared_attachment_keys SET key_nonce=? WHERE attachment_uuid=?',['ss',$savedNonce,$r['attachment']]));}
    elseif($r['action']==='snapshot'){$rows=[];foreach(['vault_shared_email_keys','vault_shared_attachment_keys'] as $t){$v=$this->db->preparedQuery('SELECT * FROM '.$t.' WHERE share_id IN (SELECT id FROM vault_shared_folders WHERE owner_account_id=?)',['i',$this->k['eig']]);while($z=$v->fetch_assoc())$rows[]=hash('sha256',serialize($z));}sort($rows);$this->publish('response',['hashes'=>$rows]);continue;}
    elseif($r['action']==='children'){$rows=[];$v=$this->db->preparedQuery('SELECT uuid FROM vault_folders WHERE parent_uuid=?',['s',$r['folder']]);while($z=$v->fetch_assoc())$rows[]=$z['uuid'];$this->publish('response',['children'=>$rows]);continue;}
    else{$this->fail('Unknown fixture request');}
    $this->publish('response',['success'=>true,'mail'=>$mail,'attachment'=>$att]);
   }
   (new \TrashMail\Api\Services\Vault\Ordner\OrdnerKopie($this->db))->lauf(0.1);
   usleep(100000);
  }
  $this->assertFileExists($this->dir.'result.json');$r=json_decode(file_get_contents($this->dir.'result.json'),true);$this->assertTrue($r['success'],json_encode($r));
 }
}
