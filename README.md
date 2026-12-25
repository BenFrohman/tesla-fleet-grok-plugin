# tesla-fleet

Grok Bot plugin and zero-dependency Python CLI for your own Tesla through the official [Tesla Fleet API](https://developer.tesla.com/docs/fleet-api).

- Generate the `prime256v1` keypair Tesla requires for virtual keys.
- Print the virtual key pairing URL and preview or run partner-domain registration.
- List vehicles and read a clean status summary: battery percent, range, charging state, charge limit, inside and outside temperature, locked, sentry mode, software version.
- Control commands (wake, climate, temperature, lock, unlock, charging, charge limit, honk, flash) **default to a dry-run preview** and only send a request with `--execute`, after the user explicitly confirms.

MIT licensed. Python 3.9+ standard library only, plus `openssl` for `keygen`.

## Layout

```
.grok-plugin/plugin.json        Grok plugin manifest
skills/tesla-fleet/SKILL.md     Agent skill (skill/SKILL.md is an identical copy)
scripts/tesla_fleet.py          CLI
examples/                       Offline dry-run walkthrough and a sample status summary
tests/test_tesla_fleet.py       Unit tests with mocked HTTP
well-known-host/                Static Vercel scaffold for the public key
.github/workflows/ci.yml        Tests, zero-skip check, secret and key scan
```

## Environment variables

Tokens are read only from the environment. There are no token flags, nothing is written to disk, and every message the CLI prints is passed through redaction that removes these values and `Authorization` headers.

| Variable | Used by | Purpose |
| --- | --- | --- |
| `TESLA_ACCESS_TOKEN` | `vehicles`, `status`, control commands | Third-party user access token |
| `TESLA_PARTNER_TOKEN` | `register --execute` | Partner token from the client-credentials grant |
| `TESLA_CLIENT_ID` | not read by the CLI | Your developer app client id, used by you to mint tokens |
| `TESLA_CLIENT_SECRET` | not read by the CLI | Your developer app client secret, used by you to mint tokens |
| `TESLA_REGION` | all API commands | `na`, `eu`, or `cn` (default `na`); `--region` overrides |
| `TESLA_COMMAND_PROXY` | control commands except `wake` | Base URL of a running Tesla Vehicle Command Proxy that signs commands |

Store tokens as environment secrets. Do not put them in `.env` files inside the repo, in commits, or in chat.

Scopes to request on the developer app: `openid`, `offline_access`, `vehicle_device_data` for reads, and `vehicle_cmds` plus `vehicle_charging_cmds` for controls.

### Regions

| Region | Base URL |
| --- | --- |
| `na` North America, Asia-Pacific except China | `https://fleet-api.prd.na.vn.cloud.tesla.com` |
| `eu` Europe, Middle East, Africa | `https://fleet-api.prd.eu.vn.cloud.tesla.com` |
| `cn` China | `https://fleet-api.prd.cn.vn.cloud.tesla.cn` |

## Pair your Tesla

1. **Create a Tesla developer app** at https://developer.tesla.com. Set the allowed origin to the domain that will host your public key and choose the scopes above.
2. **Generate keys** (keep them outside the repo):
   ```bash
   python3 scripts/tesla_fleet.py keygen --out-dir ~/.tesla-fleet-keys
   ```
   `private-key.pem` is written with mode 0600. `public-key.pem` is the one you publish.
3. **Host the public key** with `well-known-host/` (see [well-known-host/README.md](well-known-host/README.md)) so that
   `https://<domain>/.well-known/appspecific/com.tesla.3p.public-key.pem` serves it.
4. **Mint a partner token** with the client-credentials grant at `https://fleet-auth.prd.vn.cloud.tesla.com/oauth2/v3/token` (audience = the regional base URL), store it as `TESLA_PARTNER_TOKEN`, then register the domain once per region:
   ```bash
   python3 scripts/tesla_fleet.py register --domain <domain> --region na             # preview
   python3 scripts/tesla_fleet.py register --domain <domain> --region na --execute   # sends POST /api/1/partner_accounts
   ```
5. **Get a user access token** through Tesla's third-party authorization-code flow and store it as `TESLA_ACCESS_TOKEN`.
6. **Pair the virtual key**:
   ```bash
   python3 scripts/tesla_fleet.py pair-url --domain <domain>
   ```
   Open the printed `https://www.tesla.com/_ak/<domain>` on the phone with the Tesla app, approve the key, and confirm on the car's touchscreen.

## Commands

```bash
python3 scripts/tesla_fleet.py --help

# Setup
python3 scripts/tesla_fleet.py keygen --out-dir <dir> [--force]
python3 scripts/tesla_fleet.py pair-url --domain <domain>
python3 scripts/tesla_fleet.py register --domain <domain> [--region na|eu|cn] [--execute]

# Reads
python3 scripts/tesla_fleet.py vehicles [--region na|eu|cn]
python3 scripts/tesla_fleet.py status --vin <vin> [--raw]
python3 scripts/tesla_fleet.py status --id <id>

# Control: dry run by default; add --execute only after explicit confirmation
python3 scripts/tesla_fleet.py wake --vin <vin>
python3 scripts/tesla_fleet.py climate-on --vin <vin>
python3 scripts/tesla_fleet.py climate-off --vin <vin>
python3 scripts/tesla_fleet.py set-temp --vin <vin> --driver-c 21 --passenger-c 21
python3 scripts/tesla_fleet.py lock --vin <vin>
python3 scripts/tesla_fleet.py unlock --vin <vin>
python3 scripts/tesla_fleet.py charge-start --vin <vin>
python3 scripts/tesla_fleet.py charge-stop --vin <vin>
python3 scripts/tesla_fleet.py set-charge-limit --vin <vin> --percent 80
python3 scripts/tesla_fleet.py honk --vin <vin>
python3 scripts/tesla_fleet.py flash --vin <vin>
```

Every vehicle command takes exactly one of `--vin` or `--id`.

### Validation

- VIN: 17 characters, `A-Z` and `0-9`, excluding `I`, `O`, `Q`. Vehicle id: 1 to 20 digits.
- Domain: bare fully qualified hostname, no scheme, port, path, or credentials; IP addresses rejected.
- `--percent`: whole number 50 to 100.
- `--driver-c`, `--passenger-c`: finite Celsius values from 15 to 28.
- `TESLA_COMMAND_PROXY`: `https://host[:port]`, or `http://` only for localhost.

### Signed commands

Tesla's docs state that the Vehicle Command Proxy signs commands with the virtual key, and that an unsigned command is rejected by the vehicle and performs no action. The proxy is not required for most business vehicles and pre-2021 Model S and X. For other vehicles, run `tesla-http-proxy` from [teslamotors/vehicle-command](https://github.com/teslamotors/vehicle-command) with your `private-key.pem` and set `TESLA_COMMAND_PROXY` (for example `https://localhost:4443`). Commands other than `wake` are then posted to the proxy. This CLI does not implement the signing protocol itself.

## Tests

```bash
python3 -m unittest discover -s tests -v
bash examples/dry_run.sh
```

Tests mock every HTTP call and cover keygen, pairing URL, dry-run versus `--execute`, input validation, token redaction, region routing, proxy routing, and the plugin manifest and skill.

## License

MIT. See [LICENSE](LICENSE). Not affiliated with or endorsed by Tesla, Inc.
