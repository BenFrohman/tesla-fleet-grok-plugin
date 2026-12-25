# Host the Tesla public key on Vercel (about 2 minutes)

Tesla checks that your application domain serves your **public** key at:

```
https://<your-domain>/.well-known/appspecific/com.tesla.3p.public-key.pem
```

Only the public key goes here. Never copy `private-key.pem` into this folder.

## Steps

1. Generate the keypair (from the repo root), outside the repo:

   ```bash
   python3 scripts/tesla_fleet.py keygen --out-dir ~/.tesla-fleet-keys
   ```

2. Copy only the public key into this scaffold under Tesla's required file name:

   ```bash
   cp ~/.tesla-fleet-keys/public-key.pem well-known-host/public/.well-known/appspecific/com.tesla.3p.public-key.pem
   ```

3. Deploy the static folder to Vercel:

   ```bash
   cd well-known-host
   npx vercel --prod
   ```

   Or import the folder as a Vercel project with no framework and no build command. The files in `public/` are served as-is.

4. Attach the domain you registered as the allowed origin in your Tesla developer app (Vercel project, Settings, Domains). The domain in `register --domain` must match the root domain of that allowed origin.

5. Check it:

   ```bash
   curl -sS https://<your-domain>/.well-known/appspecific/com.tesla.3p.public-key.pem
   ```

   It should print the `-----BEGIN PUBLIC KEY-----` block from your `public-key.pem`.

The public key file is ignored by git (`*.pem`), so it is deployed from your machine but never committed.
