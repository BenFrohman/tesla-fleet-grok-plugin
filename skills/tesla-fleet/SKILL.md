---
name: tesla-fleet
description: Read and control the user's own Tesla through the official Tesla Fleet API with the tesla_fleet CLI. Covers developer-app setup, prime256v1 key generation, public-key hosting, virtual key pairing, partner registration, vehicle listing and status reads, and vehicle control commands (wake, climate, lock, unlock, charging, honk, flash) that always preview as a dry run and need the user's explicit confirmation before --execute.
license: MIT
---

# Tesla Fleet API

Use this skill when the user wants to check on or control their own Tesla (battery, range, charging, climate, locks, sentry mode, software version) through Tesla's official Fleet API, or wants to set up the developer app, keys, and virtual key pairing that make that possible.

The CLI is `scripts/tesla_fleet.py` (zero dependencies, Python 3.9+ and `openssl`). Run it as `python3 scripts/tesla_fleet.py <command>` from the plugin root.

## Safety rules (mandatory)

1. **Never send a vehicle write or control command without the user's explicit confirmation for that specific action.** Control commands are `wake`, `climate-on`, `climate-off`, `set-temp`, `lock`, `unlock`, `charge-start`, `charge-stop`, `set-charge-limit`, `honk`, and `flash`. `register --execute` is also a write (partner registration) and needs confirmation too.
2. Every control command defaults to a dry run. Run it without `--execute` first, show the user the previewed request (vehicle, command, values), and ask. Only after the user explicitly says yes, re-run the same command with `--execute`. A general "go ahead and manage my car" is not confirmation for a specific unlock or climate change.
3. Never unlock, open, or start anything on a schedule or on your own initiative. Never chain several control commands under one confirmation.
4. Tokens live only in environment variables: `TESLA_ACCESS_TOKEN` (user token for reads and commands), `TESLA_PARTNER_TOKEN` (partner token for registration), plus `TESLA_CLIENT_ID` and `TESLA_CLIENT_SECRET` (used only by the user to mint tokens). Never ask the user to paste a token into chat, never pass one on the command line, never write one into a file in the repo, and never print one. The CLI redacts them; do not work around that.
5. `private-key.pem` is secret. Never commit it, upload it, host it, or print it. Only `public-key.pem` is published, at `/.well-known/appspecific/com.tesla.3p.public-key.pem`.
6. Report only what the CLI returned. If a call fails, report the status and error; do not claim the car did something.

## One-time setup

1. **Tesla developer app.** The user creates an application at https://developer.tesla.com, sets the allowed origin to the domain that will host the public key, and selects scopes: `openid`, `offline_access`, `vehicle_device_data` (reads), `vehicle_cmds` and `vehicle_charging_cmds` (controls). China uses https://developer.tesla.cn and a separate account.
2. **Generate the keypair.**
   `python3 scripts/tesla_fleet.py keygen --out-dir ~/.tesla-fleet-keys`
   Writes `private-key.pem` (mode 0600) and `public-key.pem` (prime256v1). Keep the directory outside any git repo.
3. **Host the public key.** Copy `public-key.pem` to `well-known-host/public/.well-known/appspecific/com.tesla.3p.public-key.pem` and deploy `well-known-host/` (see its README). Confirm `https://<domain>/.well-known/appspecific/com.tesla.3p.public-key.pem` returns the public key.
4. **Register the partner domain** (once per region). Preview, confirm with the user, then execute:
   `python3 scripts/tesla_fleet.py register --domain <domain> --region na`
   `python3 scripts/tesla_fleet.py register --domain <domain> --region na --execute`
5. **Pair the virtual key.**
   `python3 scripts/tesla_fleet.py pair-url --domain <domain>`
   The user opens the printed `https://www.tesla.com/_ak/<domain>` link on the phone with the Tesla app, approves adding the key, and confirms on the car's touchscreen.
6. **Tokens.** The user stores `TESLA_ACCESS_TOKEN` (and `TESLA_PARTNER_TOKEN` for registration) as environment secrets. Access tokens expire; refresh is the user's responsibility.

Regions: `--region na` (North America and Asia-Pacific except China), `eu` (Europe, Middle East, Africa), `cn` (China). Default is `TESLA_REGION` or `na`.

## Read commands (no confirmation needed)

- `python3 scripts/tesla_fleet.py vehicles` lists the vehicles (VIN, id, name, state).
- `python3 scripts/tesla_fleet.py status --vin <vin>` (or `--id <id>`) prints battery percent, range, charging state, charge limit, inside and outside temperature, climate on/off, locked, sentry mode, and software version. Add `--raw` for the full `vehicle_data` response.
- A 408 means the car is asleep or offline. Waking it is a control command, so ask first.

## Control commands (dry run, then explicit confirmation, then --execute)

| Command | Endpoint |
| --- | --- |
| `wake` | `POST /api/1/vehicles/{vin}/wake_up` |
| `climate-on` / `climate-off` | `command/auto_conditioning_start` / `command/auto_conditioning_stop` |
| `set-temp --driver-c <C> --passenger-c <C>` | `command/set_temps` (15-28 C) |
| `lock` / `unlock` | `command/door_lock` / `command/door_unlock` |
| `charge-start` / `charge-stop` | `command/charge_start` / `command/charge_stop` |
| `set-charge-limit --percent <50-100>` | `command/set_charge_limit` |
| `honk` / `flash` | `command/honk_horn` / `command/flash_lights` |

Example flow for "unlock my car":

1. `python3 scripts/tesla_fleet.py unlock --vin <vin>` and show the dry-run preview.
2. Ask: "Unlock <vehicle> now?" Wait for an explicit yes.
3. Only then: `python3 scripts/tesla_fleet.py unlock --vin <vin> --execute`. Report the returned result.

## Signed commands

Most vehicles reject unsigned commands; only most business vehicles and pre-2021 Model S/X accept them directly. For other cars, commands must be signed with the paired virtual key by Tesla's Vehicle Command Proxy (`tesla-http-proxy` from teslamotors/vehicle-command). Set `TESLA_COMMAND_PROXY` to the proxy base URL (for example `https://localhost:4443`); control commands other than `wake` are then sent to the proxy, which signs them and forwards them to Fleet API. If an executed command fails with a signing or "unsigned" error, tell the user the proxy is needed rather than retrying.

## Verify

`python3 -m unittest discover -s tests -v` and `bash examples/dry_run.sh` run fully offline with mocked HTTP.
