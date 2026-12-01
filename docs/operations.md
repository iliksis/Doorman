# Operations runbook

Spec §3, §10 and §11 say why; this says how. Commands use `flyctl` (`fly`). The app is `iliksis-doorman` ([fly.toml](../fly.toml)); change the name if it's taken.

## 1. First setup

1. **Create the app and volume** (one machine, one volume):
   ```
   fly apps create doorman
   fly volumes create data --app iliksis-doorman --region fra --size 1 --count 1
   ```
2. **Create the Tigris bucket.** This sets the secrets `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `BUCKET_NAME` that [litestream.yml](../litestream.yml) reads:
   ```
   fly storage create --app iliksis-doorman
   ```
3. **Generate both RSA certificates** (signing and encryption) and set them as secrets, each a base64 PFX with no password:
   ```
   openssl req -x509 -newkey rsa:2048 -nodes -keyout sign.key -out sign.crt -subj "/CN=doorman-signing" -days 3650
   openssl pkcs12 -export -inkey sign.key -in sign.crt -out sign.pfx -passout pass:
   openssl req -x509 -newkey rsa:2048 -nodes -keyout enc.key -out enc.crt -subj "/CN=doorman-encryption" -days 3650
   openssl pkcs12 -export -inkey enc.key -in enc.crt -out enc.pfx -passout pass:
   fly secrets set --app iliksis-doorman Oidc__SigningCertificate="$(base64 -w0 sign.pfx)" Oidc__EncryptionCertificate="$(base64 -w0 enc.pfx)"
   ```
   Keep the `.pfx` files in a password manager, then delete the local copies. Without them the secrets can't be recreated.
4. **First deploy:** `fly deploy --remote-only`. From then on CI deploys every green push to `main` (needs the repository secret `FLY_API_TOKEN`, from `fly tokens create deploy`).
5. **Make sure there's exactly one machine:** `fly scale count 1 --app iliksis-doorman`.
6. **Domain and HTTPS:** `fly certs add <domain> --app iliksis-doorman`, then create the DNS records it prints. Check `https://<domain>/.well-known/openid-configuration`.
7. **Create the first Admin** (see §2).
8. **Run the restore test** (see §4) before any real user signs in.

## 2. `create-admin`

```
fly ssh console --app iliksis-doorman -C "dotnet /app/Doorman.dll create-admin <username>"
```

**Not implemented yet:** the CLI verbs (spec §4) don't exist in `Program.cs`, so this step is blocked until they land.

It creates a user with `IsAdmin`, prints a link for setting the password, and writes an audit event. `reset-link <username>` works the same way for any user.

## 3. Key rotation (signing and encryption certificates)

> Rotating the **encryption** certificate also makes the Data Protection key ring unreadable (spec §11): everyone is signed out.

Do one certificate at a time, so tokens already issued stay valid:

1. Generate the new certificate as in §1.3, with a validity start in the future (for example with `step certificate create --not-before`; plain `openssl req` can't set it).
2. Add it next to the old one, then deploy (note: `OidcSetup` loads one certificate per key today, so multi-certificate loading has to land first): the app signs with the newest valid certificate and keeps publishing the old key in the JWKS.
3. Restart once the new certificate's start date has passed (`fly machine restart`).
4. Remove the old certificate **14 days later**, the refresh token lifetime, and deploy again.

## 4. Restore test

Run before go-live and after every Litestream upgrade. It proves that the replica in Tigris restores into an empty machine.

1. Start a machine **without a volume**, with the same image and secrets:
   ```
   fly machine run <image> --app iliksis-doorman --region fra --name restore-test --vm-memory 512 --entrypoint sleep -- infinity
   fly ssh console --app iliksis-doorman --machine <machine-id>
   ```
   (`fly image show --app iliksis-doorman` prints the image.) Without `--machine`, `fly ssh console` picks any machine, so pass `--machine <id>` for the production count in step 4 too.
2. In that console, restore the replica to a scratch path:
   ```
   mkdir -p /data && litestream restore -config /etc/litestream.yml /data/auth.db
   ```
3. Check integrity: `sqlite3 /data/auth.db "PRAGMA integrity_check;"` must print `ok`. (If `sqlite3` is missing, `apt-get update && apt-get install -y sqlite3`.)
4. Compare the user count with production:
   ```
   sqlite3 /data/auth.db "SELECT COUNT(*) FROM AspNetUsers;"
   fly ssh console --app iliksis-doorman -C "sqlite3 /data/auth.db 'SELECT COUNT(*) FROM AspNetUsers;'"
   ```
   The numbers must match (a difference of the last second's writes is fine).
5. Destroy the test machine: `fly machine destroy <machine-id> --app iliksis-doorman --force`.
6. Note the result as a comment on the provisioning issue.

## 5. Day to day

- **Logs:** `fly logs --app iliksis-doorman`.
- **Shutdown:** `kill_timeout` is 30 seconds so Litestream's final sync finishes. Don't shorten it.
- **Migrations** run at startup and must never drop `_litestream_seq` or `_litestream_lock`.
- **Local smoke test of the image:** `docker build -t doorman .`, then run it with a named volume on `/data`, both certificate secrets as environment variables, and a `litestream.yml` mounted over `/etc/litestream.yml` that replicates to a local `path:` instead of Tigris.
