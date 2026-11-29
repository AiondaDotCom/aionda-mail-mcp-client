<?php
namespace TrashMail;
use PHPUnit\Framework\TestCase;
use TrashMail\Api\Services\Vault\HybridKemService;
require_once '/var/www/trashmail/tests/includes/classes/Api/Controllers/OrdnerV2Pruefstand.php';
require_once '/var/www/trashmail/tests/includes/classes/Api/Controllers/OrdnerKopierPruefstand.php';
final class SharedAttachmentClientHttpFixtureTest extends TestCase {
 use OrdnerKopierPruefstand;
 use OrdnerV2Pruefstand {tearDown as baseTearDown;}
 private string $dir='/tmp/sakt-client-';
 protected function tearDown():void {foreach($this->k as $id)$this->db->execute('DELETE FROM mail_access_tokens WHERE account_id=?',['i',$id]);$this->baseTearDown();}
 private function publish(string $name,array $data):void {file_put_contents($this->dir.$name.'.json',json_encode($data));chmod($this->dir.$name.'.json',0600);}
 public function testLiveClient():void {
  $accounts=[];$kem=new HybridKemService();
  foreach(['eig','q'] as $role){
   $this->assertTrue($this->db->execute('UPDATE enterprise_employee SET mcp_enabled=1 WHERE account_id=?',['i',$this->k[$role]]));
   $keys=$kem->generateKeypair();$this->assertTrue($keys['success']);
   $this->assertTrue($this->db->execute('UPDATE vault_config SET x25519_public_key=?,mlkem_public_key=? WHERE account_id=?',['ssi',base64_decode($keys['x25519PublicKey']),base64_decode($keys['mlkemPublicKey']),$this->k[$role]]));
   $token='tmpat_'.rtrim(strtr(base64_encode(random_bytes(32)),'+/','-_'),'=');
   $this->assertTrue($this->db->execute('INSERT INTO mail_access_tokens(account_id,token_hash,token_prefix,name)VALUES(?,?,?,?)',['isss',$this->k[$role],hash('sha256',$token),'sakt','Shared attachment isolated HTTP']));
   $accounts[$role]=['name'=>$this->n[$role],'token'=>$token,'keys'=>$keys,'master'=>base64_encode(random_bytes(32))];
  }
  $mail=null;$att=null;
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
    }elseif($r['action']==='revoke'){$this->assertTrue($this->db->execute('UPDATE vault_shared_folders SET revoked_at=NOW() WHERE folder_uuid=?',['s',$this->o['W']]));}
    elseif($r['action']==='purge'){$this->assertTrue($this->db->execute('UPDATE vault_emails SET is_deleted=2 WHERE uuid=?',['s',$mail]));}
    else{$this->fail('Unknown fixture request');}
    $this->publish('response',['success'=>true,'mail'=>$mail,'attachment'=>$att]);
   }
   (new \TrashMail\Api\Services\Vault\Ordner\OrdnerKopie($this->db))->lauf(0.1);
   usleep(100000);
  }
  $this->assertFileExists($this->dir.'result.json');$r=json_decode(file_get_contents($this->dir.'result.json'),true);$this->assertTrue($r['success'],json_encode($r));
 }
}
