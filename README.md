# Secure Drop

Secure-drop provides a way for users to securely, using browser-side PGP encryption on the client, submit files and/or messages to specified recipients in the Ethereum Foundation via a [web form](https://secure-drop.ethereum.org/).
![Image](screenshot.png)

## User flow

1. User writes a message and may select files for a selected recipient.
2. The user's browser encrypts the content using [OpenPGP.js](https://openpgpjs.org/) with a public key of the recipient, before submitting the encrypted content to the server.
3. The server uses its email delivery service to send the email to the intended recipient.
4. The recipient receives the encrypted message/file, and can then decrypt it using their private PGP key.


## Dependencies

Docker Compose.


### Third Party Services

* AWS SES (for email delivery)
* Cloudflare Turnstile (for bot protection)
* Kissflow API (optional - for KYC submission tracking)
* zkPassport (optional passport verification for Legal submissions, see below). The pieces involved: the zkPassport mobile app on the applicant's phone, zkPassport's end-to-end encrypted bridge relay that carries the proof from the phone to the browser, a per-domain config lookup the browser SDK makes against zkPassport's dashboard API, zkPassport's circuits CDN and an Ethereum mainnet RPC (the SDK's built-in endpoint unless `ETH_RPC_URL` is set) that the verifier reads during verification.


## New setup

Make a fork of the repository. Set environment variables in `.env` file, using the provided example. Customise the templates and code. Update public keys in [static/js/public-keys.js](static/js/public-keys.js). Deploy to your web server or K8s cluster.

### Kissflow Integration (Optional)

The application now supports automatic integration with Kissflow for KYC submission tracking. When enabled, legal submissions with a Grant ID will automatically update the corresponding AOG (Approval of Grants) item in Kissflow with the submission identifier.

To enable Kissflow integration:
1. Add the following to your `.env` file:
   ```
   KISSFLOW_SUBDOMAIN=ethereum
   KISSFLOW_ACCESS_KEY_ID=your_access_key_id
   KISSFLOW_ACCESS_KEY_SECRET=your_access_key_secret
   KISSFLOW_ACCOUNT_ID=your_account_id
   KISSFLOW_PROCESS_ID=your_aog_process_id
   ```
2. Ensure your Kissflow API has permissions to read and update AOG items
3. Test the integration using `python test_kissflow_integration.py`

## Passport verification (zkPassport)

Legal submissions offer an optional button, "Verify passport with zkPassport". The applicant scans a QR code (or opens a link on their phone), the zkPassport app reads the passport chip, checks the applicant's face against the passport photo, and produces a zero-knowledge proof on the phone. The proof travels with the rest of the submission and is checked by a small Node service in [verifier/](verifier/) before the email is sent. Applicants who do not use the button submit exactly as before.

What Legal receives, all under the one submission identifier: the applicant's message and files as today, plus two more encrypted attachments in the same `.pgp` shape as the files, `passport-fields-verified.txt.pgp` with the passport fields (full name, first and last name, date of birth, nationality, gender, passport number, expiry date, issuing country, document type) and `passport-proof-bundle.json.pgp` with everything needed to verify the proof again later. The subject carries `[ZK-VERIFIED-PASSPORT]`, the Kissflow entry `zk-verified`, and the body ends with a plain status line. If the applicant submits a proof that does not verify, the submission still goes through with the message and files, the subject carries `[ZK-PASSPORT-PROOF-FAILED]`, the Kissflow entry `zk-proof-failed`, the status line says the proof failed, and the applicant is told legal may ask for a photo of the passport instead. The verifier's reasons for refusing the proof, and the proof itself so engineering can replay it, are attached as `passport-proof-failed.json.pgp`, encrypted to the same key.

For Legal: the subject marker is the source of truth. It is written by the server only after the verifier accepted the proof, and nothing the applicant sends can add it. The passport attachments (`passport-fields-verified.txt.pgp`, `passport-proof-bundle.json.pgp`, `passport-proof-failed.json.pgp`) can only come from the verifier, because uploads using those file names are refused. Everything else in the email, the message and the other attachments, is what the applicant chose to send. Submissions without a proof carry a status line saying whether verification was not attempted or was attempted and failed.

The web app passes the proof to the verifier without reading it. The verifier holds the passport fields in memory only while handling that one request, never logs or stores them, and returns them to the web app already encrypted to the Legal key from [static/js/public-keys.js](static/js/public-keys.js).

Settings, in `.env`:

```
ZKPASSPORT_DOMAIN='secure-drop.ethereum.org'   # the hostname proofs are bound to; must match on web and verifier
ZKPASSPORT_FACEMATCH='strict'                  # strict (default), regular, or off
CACHE_DIR='/tmp/zkp'                           # verifier only; where it caches verification artifacts (default shown)
ETH_RPC_URL='https://...'                      # verifier only; must be an Ethereum mainnet JSON-RPC http(s) URL, used for the registry reads during verification; empty uses the SDK's built-in endpoint
```

`docker compose up` starts the verifier next to the web app and points the web app at it with `VERIFIER_URL`.

Tests: `cd verifier && npm test` for the verifier, `python test_server.py` for the web app.

To move to a new zkPassport SDK release, run `cd verifier && npm run update:zkpassport` (add `-- 0.22.1` for a specific release), then run the tests. That one command pins the SDK together with the registry and utils versions the release depends on, installs them, and rebuilds the browser copy of the SDK, so the browser and the verifier always run the same version.

The browser copy is `static/js/zkpassport-sdk.min.js`, with the QR library next to it in `static/js/qrcode.min.js`. Both are built by `npm run build:browser`, which only needs running by hand if you change the build script itself.

Deploying: the compose file covers local use. In production, run the verifier image (published by CI as `<repo>-verifier`) next to the web image.

Web container:

- `VERIFIER_URL`: required. The verifier container's listening address, e.g. `http://verifier:3000`.
- `ZKPASSPORT_DOMAIN`: required. This site's hostname, e.g. `secure-drop.ethereum.org`. Proofs are bound to it.
- `ZKPASSPORT_FACEMATCH`: optional. `strict` (default, recommended), `regular` or `off`.

Verifier container:

- `ZKPASSPORT_DOMAIN` and `ZKPASSPORT_FACEMATCH`: same values as the web container.
- `ETH_RPC_URL`: optional. Your own Ethereum mainnet RPC for the registry reads. The verifier won't start if it isn't mainnet. Without it, the SDK's built-in endpoint is used.
- `CACHE_DIR`: optional, default `/tmp/zkp`. It and `/tmp` must be writable. The cache is about 5 MB and disposable, so an `emptyDir` works.

The EF deployment runs the verifier as its own pod. A merge to master reaches testing about 5 minutes after CI succeeds. Production rollout is gated by DevOps.

### Keeping the zkPassport SDK current

The zkPassport app on applicants' phones updates on its own schedule, and a verifier that falls behind starts rejecting valid proofs. The `zkPassport SDK update` workflow checks once a day for a new stable SDK release. When there is one, it pushes the bump to a branch, runs the verifier tests, and opens an issue titled "zkPassport SDK X is out" with the test result and an "Open the pull request" link.

- **Tests passed:** click the link, create the pull request and merge it when CI passes. Testing updates about 5 minutes after CI on master succeeds. Make one real-passport submission on testing, because the tests use a stand-in SDK and cannot vouch for real proofs. Production follows when DevOps rolls it out.
- **Tests failed:** the bump needs code changes. Hand the issue to a developer, who opens the pull request from the link and pushes fixes to its branch.
- **Urgent:** run the workflow by hand from the Actions tab ("Run workflow") instead of waiting for the daily check.
- **Rollback:** revert the merge.
- **A newer release arrives first:** the workflow closes the older issue and deletes its branch, unless a pull request is open from it or someone has pushed commits to it.

The workflow opens an issue rather than the pull request itself because GitHub Actions is not allowed to create pull requests in this repository. GitHub disables scheduled workflows in public repositories after 60 days without repository activity, so if the issues stop coming, re-enable the workflow from the Actions tab.

## Security

If the server running the service were to be compromised, this could lead to severe issues such as public keys and email addresses being changed/added so that an attacker can also read the encrypted messages.

A server operator should follow best practises for security when setting up and operating the server running the service.

With passport verification enabled, the web app relays the proof and the phone's description of the disclosed fields to the verifier without reading or logging them. The verifier holds the passport fields in memory for the duration of one request, never writes or logs them, and passes them on only as PGP ciphertext to the Legal key. Verification runs locally in the verifier; zkPassport's hosted verifier is never contacted.


## Run
```
docker compose up
```

The server will be listening on 4200 port.
