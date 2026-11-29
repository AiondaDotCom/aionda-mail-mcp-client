from pathlib import Path
import os,subprocess
root=Path(__file__).resolve().parents[2]
container=os.environ.get('SHARED_ATTACHMENT_PHP','sakt_php')
for name in ['fixture','request','response','result']:
 subprocess.run(['docker','exec',container,'rm','-f','/tmp/sakt-client-'+name+'.json'],check=True)
subprocess.run(['docker','cp',str(root/'tools/shared-attachment/HttpFixtureTest.php'),container+':/tmp/SharedAttachmentClientHttpFixtureTest.php'],check=True)
with open('/tmp/sakt-client-fixture.log','w') as log:
 p=subprocess.Popen(['docker','exec',container,'php','-d','output_buffering=10485760','-d','xdebug.mode=off','tests/phpunit.phar','--bootstrap','tests/bootstrap.php','/tmp/SharedAttachmentClientHttpFixtureTest.php'],stdout=log,stderr=subprocess.STDOUT)
 n=subprocess.run(['node',str(root/'tools/shared-attachment/live.mjs')])
 try:code=p.wait(timeout=20)
 except subprocess.TimeoutExpired:p.terminate();raise
 print('Client exit',n.returncode,'PHP fixture exit',code)
 raise SystemExit(n.returncode or code)
