# Real MCP folder-move probe

Use an isolated disposable PHP test database and matching HTTP endpoint. The
fixture runs a worker over that database: do not run other fixture suites in
parallel. Never point this probe at production.

```sh
npm run build
SHARED_ATTACHMENT_PHP=sakt_php SHARED_ATTACHMENT_HTTP=http://127.0.0.1:28767 python3 tools/move-folder/run.py
```

The PHP container must have the Ordner-v2/shared-attachment backend and test
helpers. Defaults match the local isolated sakt setup. Runtime fixture JSON
contains private test key material; do not print or publish it. The runner uses
/tmp/mcp-move-* inside the container and /tmp/mcp-move-fixture.log on the host.

The probe creates fresh owner, recipient and unrelated accounts, a private
folder with a child, and two independently encrypted attachments containing
12,021 random binary bytes. It shares a destination, confirms the real move
preview, interrupts the first key upload after structural commitment, starts a
new client, and resumes using the original send identifier. It verifies that
status polling leaves capsule rows unchanged and that resume sends no further
move request. Fresh recipient downloads of both attachments must match the
original bytes. An unrelated account cannot download, and a readonly guest
cannot move the child (server code 210).

Own build acceptance: 53 real HTTP requests, PHP 1 test / 57 assertions,
two matching 12,021-byte downloads. The pre-fix probe failed with one missing
folder capsule and ATTACHMENT_DECRYPTION_FAILED. Unit coverage additionally
checks lost commit responses, both send-identifier aliases across restart,
partial uploads, recipient revocation, missing keys and missing local plans.
