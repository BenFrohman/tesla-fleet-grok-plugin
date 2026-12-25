#!/usr/bin/env python3
"""tesla_fleet: zero-dependency CLI for the official Tesla Fleet API.

Reads (vehicles, status) use TESLA_ACCESS_TOKEN. Partner registration uses
TESLA_PARTNER_TOKEN. Every vehicle write/control command and the partner
registration default to a dry-run preview and only send an HTTP request when
--execute is passed.

Tokens are read from environment variables only. They are never accepted as
command-line arguments, never written to disk, and are redacted from every
message this program prints.

Most vehicles (everything except most business vehicles and pre-2021 Model S/X)
reject unsigned commands. For those vehicles, point TESLA_COMMAND_PROXY at a
running Tesla Vehicle Command Proxy, which signs commands with the virtual key.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Optional

VERSION = "1.0.0"

REGION_BASE_URLS = {
    "na": "https://fleet-api.prd.na.vn.cloud.tesla.com",
    "eu": "https://fleet-api.prd.eu.vn.cloud.tesla.com",
    "cn": "https://fleet-api.prd.cn.vn.cloud.tesla.cn",
}

PAIRING_URL_PREFIX = "https://www.tesla.com/_ak/"
PUBLIC_KEY_PATH = "/.well-known/appspecific/com.tesla.3p.public-key.pem"

SECRET_ENV_VARS = (
    "TESLA_ACCESS_TOKEN",
    "TESLA_PARTNER_TOKEN",
    "TESLA_CLIENT_ID",
    "TESLA_CLIENT_SECRET",
)

TEMP_MIN_C = 15.0
TEMP_MAX_C = 28.0
CHARGE_LIMIT_MIN = 50
CHARGE_LIMIT_MAX = 100

HTTP_TIMEOUT_S = 30

# Control commands: name -> (HTTP path suffix, body kind or None)
CONTROL_COMMANDS: dict[str, tuple[str, Optional[str]]] = {
    "wake": ("wake_up", None),
    "climate-on": ("command/auto_conditioning_start", None),
    "climate-off": ("command/auto_conditioning_stop", None),
    "set-temp": ("command/set_temps", "temps"),
    "lock": ("command/door_lock", None),
    "unlock": ("command/door_unlock", None),
    "charge-start": ("command/charge_start", None),
    "charge-stop": ("command/charge_stop", None),
    "set-charge-limit": ("command/set_charge_limit", "percent"),
    "honk": ("command/honk_horn", None),
    "flash": ("command/flash_lights", None),
}


class CliError(Exception):
    """User-facing error. Message is redacted before printing."""

    def __init__(self, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.exit_code = exit_code


# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------

_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/=]+")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization\"?\s*[:=]\s*\"?)([^\"',}\s]+(?:\s+[^\"',}\s]+)?)"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\b")


def secret_values(environ: Optional[dict] = None) -> list[str]:
    env = os.environ if environ is None else environ
    vals = []
    for name in SECRET_ENV_VARS:
        v = env.get(name)
        if v and v.strip():
            vals.append(v.strip())
    return sorted(set(vals), key=len, reverse=True)


_PLACEHOLDER_RE = re.compile(r"(?i)^(bearer\s+)?\$TESLA_[A-Z_]+$")


def _redact_auth_header(m: "re.Match[str]") -> str:
    # Dry-run previews name the environment variable ("Bearer $TESLA_ACCESS_TOKEN");
    # that placeholder is not a secret, so keep it readable.
    if _PLACEHOLDER_RE.match(m.group(2).strip()):
        return m.group(0)
    return m.group(1) + "[REDACTED]"


def redact(text: Any, environ: Optional[dict] = None) -> str:
    s = text if isinstance(text, str) else str(text)
    for v in secret_values(environ):
        s = s.replace(v, "[REDACTED]")
    s = _AUTH_HEADER_RE.sub(_redact_auth_header, s)
    s = _BEARER_RE.sub(lambda m: m.group(1) + " [REDACTED]", s)
    s = _JWT_RE.sub("[REDACTED]", s)
    return s


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------

_VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")
_ID_RE = re.compile(r"^[0-9]{1,20}$")
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


def validate_vin(vin: str) -> str:
    v = (vin or "").strip().upper()
    if not _VIN_RE.match(v):
        raise CliError("invalid VIN: expected 17 characters (A-Z, 0-9, excluding I, O, Q)")
    return v


def validate_vehicle_id(vid: str) -> str:
    v = (vid or "").strip()
    if not _ID_RE.match(v):
        raise CliError("invalid vehicle id: expected 1-20 digits")
    return v


def validate_domain(domain: str) -> str:
    d = (domain or "").strip().lower()
    if not d:
        raise CliError("invalid domain: empty")
    if any(x in d for x in ("://", "/", ":", "@", "?", "#", " ")):
        raise CliError(
            "invalid domain: pass a bare hostname such as example.com "
            "(no scheme, port, path, or credentials)"
        )
    if len(d) > 253 or d.endswith("."):
        raise CliError("invalid domain: bad length or trailing dot")
    labels = d.split(".")
    if len(labels) < 2:
        raise CliError("invalid domain: expected a fully qualified domain such as example.com")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise CliError(
                "invalid domain: labels may contain a-z, 0-9 and hyphens, "
                "and may not start or end with a hyphen"
            )
    if not _TLD_RE.match(labels[-1]):
        raise CliError("invalid domain: top-level label must be alphabetic")
    if all(part.isdigit() for part in labels):
        raise CliError("invalid domain: IP addresses are not allowed; Tesla requires a domain you control")
    return d


def validate_percent(value: Any) -> int:
    s = str(value).strip()
    if not re.match(r"^[0-9]{1,3}$", s):
        raise CliError(
            f"invalid charge limit: expected a whole number from {CHARGE_LIMIT_MIN} to {CHARGE_LIMIT_MAX}"
        )
    n = int(s)
    if not (CHARGE_LIMIT_MIN <= n <= CHARGE_LIMIT_MAX):
        raise CliError(f"invalid charge limit: {n} is outside {CHARGE_LIMIT_MIN}-{CHARGE_LIMIT_MAX}")
    return n


def validate_temp_c(value: Any, label: str) -> float:
    s = str(value).strip()
    try:
        t = float(s)
    except ValueError:
        raise CliError(f"invalid {label}: expected a temperature in Celsius")
    if not math.isfinite(t):
        raise CliError(f"invalid {label}: must be a finite number")
    if not (TEMP_MIN_C <= t <= TEMP_MAX_C):
        raise CliError(f"invalid {label}: {t} C is outside {TEMP_MIN_C:g}-{TEMP_MAX_C:g} C")
    return round(t, 1)


def resolve_region(region: Optional[str], environ: Optional[dict] = None) -> str:
    env = os.environ if environ is None else environ
    r = (region or env.get("TESLA_REGION") or "na").strip().lower()
    if r not in REGION_BASE_URLS:
        raise CliError("invalid region: choose na, eu, or cn")
    return r


def base_url_for(region: str) -> str:
    return REGION_BASE_URLS[region]


def validate_proxy_url(url: str) -> str:
    u = (url or "").strip().rstrip("/")
    parts = urllib.parse.urlsplit(u)
    host = (parts.hostname or "").lower()
    if parts.username or parts.password:
        raise CliError("invalid TESLA_COMMAND_PROXY: credentials in the URL are not allowed")
    if parts.query or parts.fragment or parts.path not in ("", "/"):
        raise CliError("invalid TESLA_COMMAND_PROXY: expected scheme://host[:port] with no path")
    if parts.scheme == "https" and host:
        return u
    if parts.scheme == "http" and host in ("localhost", "127.0.0.1", "::1"):
        return u
    raise CliError(
        "invalid TESLA_COMMAND_PROXY: use https://host[:port], or http://localhost[:port] for a local proxy"
    )


def vehicle_tag(vin: Optional[str], vid: Optional[str]) -> str:
    if bool(vin) == bool(vid):
        raise CliError("pass exactly one of --vin <vin> or --id <id>")
    if vin:
        return validate_vin(vin)
    return validate_vehicle_id(vid or "")


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


Transport = Callable[[str, str, dict, Optional[bytes]], tuple[int, bytes]]


def urllib_transport(method: str, url: str, headers: dict, body: Optional[bytes]) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=HTTP_TIMEOUT_S) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        try:
            data = e.read()
        except Exception:
            data = b""
        return e.code, data
    except urllib.error.URLError as e:
        host = urllib.parse.urlsplit(url).hostname
        raise CliError(f"network error calling {host}: {redact(getattr(e, 'reason', e))}", 3)
    except TimeoutError:
        raise CliError("network timeout calling Tesla Fleet API", 3)


def get_token(name: str, environ: Optional[dict] = None) -> str:
    env = os.environ if environ is None else environ
    tok = (env.get(name) or "").strip()
    if not tok:
        raise CliError(
            f"{name} is not set. Export it as an environment variable "
            "(never pass tokens on the command line)."
        )
    if not tok.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in tok):
        raise CliError(f"{name} contains whitespace or invalid characters; check the environment secret.")
    return tok


def api_call(
    method: str,
    url: str,
    token: str,
    payload: Optional[dict] = None,
    transport: Optional[Transport] = None,
) -> tuple[int, Any]:
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/json",
        "User-Agent": f"tesla-fleet-grok-plugin/{VERSION}",
    }
    body: Optional[bytes] = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif method == "POST":
        body = b"{}"
        headers["Content-Type"] = "application/json"
    send = transport or urllib_transport
    status, raw = send(method, url, headers, body)
    text = raw.decode("utf-8", errors="replace") if raw else ""
    try:
        data: Any = json.loads(text) if text else {}
    except json.JSONDecodeError:
        data = {"raw": text[:2000]}
    return status, data


def explain_status(status: int) -> str:
    return {
        301: "redirect refused",
        302: "redirect refused",
        307: "redirect refused",
        308: "redirect refused",
        401: "unauthorized: token missing, expired, or issued for the wrong region",
        403: "forbidden: missing scope, app not registered in this region, or virtual key not paired",
        404: "not found: check the VIN/id and region",
        408: "vehicle unavailable: it may be asleep or offline (try the wake command)",
        412: "account or region mismatch",
        421: "misdirected request: the account belongs to a different region; retry with --region",
        422: "vehicle rejected the request (commands may need signing by the Vehicle Command Proxy)",
        429: "rate limited",
        500: "Tesla server error",
        503: "Tesla service unavailable",
    }.get(status, "request failed")


# --------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------

def emit(obj: Any, out=None) -> None:
    stream = out or sys.stdout
    stream.write(redact(json.dumps(obj, indent=2, sort_keys=True)) + "\n")


def request_preview(method: str, url: str, payload: Optional[dict], token_env: str) -> dict:
    preview: dict[str, Any] = {
        "method": method,
        "url": url,
        "headers": {"Authorization": "Bearer $" + token_env, "Accept": "application/json"},
    }
    if method == "POST":
        preview["headers"]["Content-Type"] = "application/json"
    if payload is not None:
        preview["body"] = payload
    return preview


# --------------------------------------------------------------------------
# Setup helpers
# --------------------------------------------------------------------------

def cmd_keygen(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).expanduser()
    priv = out_dir / "private-key.pem"
    pub = out_dir / "public-key.pem"
    openssl = shutil.which("openssl")
    if not openssl:
        raise CliError("openssl not found on PATH; install OpenSSL to generate the keypair", 3)
    # lexists: a dangling symlink counts as existing, so it is refused (or replaced with --force)
    # instead of crashing later in os.open(..., O_EXCL).
    existing = [p.name for p in (priv, pub) if os.path.lexists(p)]
    if existing and not args.force:
        raise CliError(
            f"refusing to overwrite existing {', '.join(existing)} in the output directory (use --force)"
        )
    if out_dir.exists() and not out_dir.is_dir():
        raise CliError(f"--out-dir {out_dir} exists and is not a directory")
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise CliError(f"cannot create --out-dir {out_dir}: {e.strerror or e}", 3)
    if args.force:
        for p in (priv, pub):
            if os.path.lexists(p):
                if p.is_dir() and not p.is_symlink():
                    raise CliError(f"cannot overwrite {p}: it is a directory")
                p.unlink()
    old_umask = os.umask(0o077)
    try:
        fd = os.open(str(priv), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        r = subprocess.run(
            [openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise CliError("openssl failed to generate the private key: " + redact(r.stderr.strip()), 3)
        os.chmod(priv, 0o600)
        r = subprocess.run(
            [openssl, "ec", "-in", str(priv), "-pubout", "-out", str(pub)],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise CliError("openssl failed to derive the public key: " + redact(r.stderr.strip()), 3)
        os.chmod(pub, 0o644)
    finally:
        os.umask(old_umask)
    mode = stat.S_IMODE(priv.stat().st_mode)
    emit({
        "ok": True,
        "curve": "prime256v1",
        "private_key": str(priv),
        "private_key_mode": format(mode, "04o"),
        "public_key": str(pub),
        "host_public_key_at": PUBLIC_KEY_PATH,
        "warning": "Keep private-key.pem secret. Never commit it or host it. Only public-key.pem is published.",
    })
    return 0


def cmd_pair_url(args: argparse.Namespace) -> int:
    d = validate_domain(args.domain)
    emit({
        "domain": d,
        "pairing_url": PAIRING_URL_PREFIX + d,
        "public_key_url": "https://" + d + PUBLIC_KEY_PATH,
        "note": (
            "Open the pairing URL on the phone with the Tesla app, approve adding the key, "
            "and confirm on the vehicle touchscreen."
        ),
    })
    return 0


def cmd_register(args: argparse.Namespace, transport: Optional[Transport] = None) -> int:
    d = validate_domain(args.domain)
    region = resolve_region(args.region)
    url = base_url_for(region) + "/api/1/partner_accounts"
    payload = {"domain": d}
    if not args.execute:
        emit({
            "dry_run": True,
            "region": region,
            "request": request_preview("POST", url, payload, "TESLA_PARTNER_TOKEN"),
            "public_key_must_be_live_at": "https://" + d + PUBLIC_KEY_PATH,
            "note": "Nothing was sent. Re-run with --execute to register. Register once per region you operate in.",
        })
        return 0
    token = get_token("TESLA_PARTNER_TOKEN")
    status, data = api_call("POST", url, token, payload, transport)
    ok = 200 <= status < 300
    emit({
        "ok": ok,
        "status": status,
        "region": region,
        "domain": d,
        "response": data,
        **({} if ok else {"error": explain_status(status)}),
    })
    return 0 if ok else 1


# --------------------------------------------------------------------------
# Reads
# --------------------------------------------------------------------------

def cmd_vehicles(args: argparse.Namespace, transport: Optional[Transport] = None) -> int:
    region = resolve_region(args.region)
    token = get_token("TESLA_ACCESS_TOKEN")
    url = base_url_for(region) + "/api/1/vehicles"
    status, data = api_call("GET", url, token, None, transport)
    if not (200 <= status < 300):
        emit({"ok": False, "status": status, "region": region, "error": explain_status(status), "response": data})
        return 1
    items = data.get("response", []) if isinstance(data, dict) else []
    vehicles = []
    for v in items if isinstance(items, list) else []:
        if isinstance(v, dict):
            vid = v.get("id_s", v.get("id"))
            vehicles.append({
                "vin": v.get("vin"),
                "id": str(vid) if vid is not None else None,
                "display_name": v.get("display_name"),
                "state": v.get("state"),
            })
    emit({"ok": True, "region": region, "count": len(vehicles), "vehicles": vehicles})
    return 0


def summarize_vehicle_data(data: Any) -> dict:
    r = data.get("response", {}) if isinstance(data, dict) else {}
    if not isinstance(r, dict):
        r = {}
    charge = r.get("charge_state") or {}
    climate = r.get("climate_state") or {}
    vstate = r.get("vehicle_state") or {}
    if not isinstance(charge, dict):
        charge = {}
    if not isinstance(climate, dict):
        climate = {}
    if not isinstance(vstate, dict):
        vstate = {}
    return {
        "vin": r.get("vin"),
        "display_name": r.get("display_name"),
        "state": r.get("state"),
        "battery_percent": charge.get("battery_level"),
        "battery_range_miles": charge.get("battery_range"),
        "charging_state": charge.get("charging_state"),
        "charge_limit_percent": charge.get("charge_limit_soc"),
        "inside_temp_c": climate.get("inside_temp"),
        "outside_temp_c": climate.get("outside_temp"),
        "climate_on": climate.get("is_climate_on"),
        "locked": vstate.get("locked"),
        "sentry_mode": vstate.get("sentry_mode"),
        "software_version": vstate.get("car_version"),
    }


def cmd_status(args: argparse.Namespace, transport: Optional[Transport] = None) -> int:
    tag = vehicle_tag(args.vin, args.id)
    region = resolve_region(args.region)
    token = get_token("TESLA_ACCESS_TOKEN")
    url = base_url_for(region) + f"/api/1/vehicles/{tag}/vehicle_data"
    status, data = api_call("GET", url, token, None, transport)
    if not (200 <= status < 300):
        emit({"ok": False, "status": status, "region": region, "error": explain_status(status), "response": data})
        return 1
    result: dict[str, Any] = {"ok": True, "region": region, "summary": summarize_vehicle_data(data)}
    if args.raw:
        result["raw"] = data
    emit(result)
    return 0


# --------------------------------------------------------------------------
# Control (dry-run by default)
# --------------------------------------------------------------------------

def build_control_request(args: argparse.Namespace, environ: Optional[dict] = None) -> dict:
    env = os.environ if environ is None else environ
    name = args.command
    suffix, body_kind = CONTROL_COMMANDS[name]
    tag = vehicle_tag(args.vin, args.id)
    region = resolve_region(args.region, env)
    payload: Optional[dict] = None
    if body_kind == "temps":
        payload = {
            "driver_temp": validate_temp_c(args.driver_c, "--driver-c"),
            "passenger_temp": validate_temp_c(args.passenger_c, "--passenger-c"),
        }
    elif body_kind == "percent":
        payload = {"percent": validate_percent(args.percent)}
    proxy = (env.get("TESLA_COMMAND_PROXY") or "").strip()
    signed_route = bool(proxy) and name != "wake"
    base = validate_proxy_url(proxy) if signed_route else base_url_for(region)
    return {
        "command": name,
        "region": region,
        "vehicle": tag,
        "method": "POST",
        "url": f"{base}/api/1/vehicles/{tag}/{suffix}",
        "body": payload,
        "routed_via": "TESLA_COMMAND_PROXY" if signed_route else "fleet-api",
    }


def cmd_control(args: argparse.Namespace, transport: Optional[Transport] = None) -> int:
    req = build_control_request(args)
    if not args.execute:
        out: dict[str, Any] = {
            "dry_run": True,
            "command": req["command"],
            "region": req["region"],
            "routed_via": req["routed_via"],
            "request": request_preview("POST", req["url"], req["body"], "TESLA_ACCESS_TOKEN"),
            "note": (
                "Nothing was sent. This is a vehicle control command: get the user's explicit "
                "confirmation, then re-run with --execute."
            ),
        }
        if req["command"] != "wake" and req["routed_via"] == "fleet-api":
            out["signing_note"] = (
                "Most vehicles reject unsigned commands. Set TESLA_COMMAND_PROXY to a running Tesla "
                "Vehicle Command Proxy so the command is signed with your paired virtual key."
            )
        emit(out)
        return 0
    token = get_token("TESLA_ACCESS_TOKEN")
    status, data = api_call("POST", req["url"], token, req["body"], transport)
    http_ok = 200 <= status < 300
    ok = http_ok
    result = data.get("response") if isinstance(data, dict) else None
    if http_ok and isinstance(result, dict) and result.get("result") is False:
        ok = False
    emit({
        "ok": ok,
        "status": status,
        "command": req["command"],
        "region": req["region"],
        "routed_via": req["routed_via"],
        "response": data,
        **({} if http_ok else {"error": explain_status(status)}),
    })
    return 0 if ok else 1


# --------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------

class RedactingParser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        sys.stderr.write(redact(f"error: {message}") + "\n")
        raise SystemExit(2)


def add_region(p: argparse.ArgumentParser) -> None:
    p.add_argument("--region", choices=sorted(REGION_BASE_URLS), default=None,
                   help="Fleet API region: na, eu, cn (default: TESLA_REGION or na)")


def add_vehicle(p: argparse.ArgumentParser) -> None:
    p.add_argument("--vin", help="17-character vehicle VIN")
    p.add_argument("--id", help="numeric vehicle id")


def add_execute_gate(p: argparse.ArgumentParser) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument("--execute", action="store_true",
                   help="actually send the request (default is a dry-run preview)")
    g.add_argument("--dry-run", action="store_true", help="preview only (default)")


def build_parser() -> argparse.ArgumentParser:
    parser = RedactingParser(
        prog="tesla_fleet",
        description="Tesla Fleet API CLI (tokens from environment variables only).",
    )
    parser.add_argument("--version", action="version", version=f"tesla_fleet {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=RedactingParser)

    p = sub.add_parser("keygen", help="generate a prime256v1 EC keypair with openssl")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--force", action="store_true", help="overwrite existing key files")

    p = sub.add_parser("pair-url", help="print the virtual key pairing URL")
    p.add_argument("--domain", required=True)

    p = sub.add_parser("register", help="partner account registration (dry-run unless --execute)")
    p.add_argument("--domain", required=True)
    add_region(p)
    add_execute_gate(p)

    p = sub.add_parser("vehicles", help="list vehicles on the account")
    add_region(p)

    p = sub.add_parser("status", help="read vehicle data summary")
    add_vehicle(p)
    add_region(p)
    p.add_argument("--raw", action="store_true", help="include the full vehicle_data response")

    for name in CONTROL_COMMANDS:
        p = sub.add_parser(name, help=f"{name} (dry-run unless --execute)")
        add_vehicle(p)
        add_region(p)
        add_execute_gate(p)
        if name == "set-temp":
            p.add_argument("--driver-c", required=True)
            p.add_argument("--passenger-c", required=True)
        if name == "set-charge-limit":
            p.add_argument("--percent", required=True)

    return parser


def run(argv: list[str], transport: Optional[Transport] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "keygen":
        return cmd_keygen(args)
    if args.command == "pair-url":
        return cmd_pair_url(args)
    if args.command == "register":
        return cmd_register(args, transport)
    if args.command == "vehicles":
        return cmd_vehicles(args, transport)
    if args.command == "status":
        return cmd_status(args, transport)
    if args.command in CONTROL_COMMANDS:
        return cmd_control(args, transport)
    raise CliError(f"unknown command {args.command}")


def main(argv: Optional[list[str]] = None) -> int:
    try:
        return run(sys.argv[1:] if argv is None else argv)
    except CliError as e:
        sys.stderr.write(redact(f"error: {e}") + "\n")
        return e.exit_code
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        return 130
    except Exception as e:  # never print an unredacted traceback (it could echo request headers)
        sys.stderr.write(redact(f"error: unexpected {type(e).__name__}: {e}") + "\n")
        return 3


if __name__ == "__main__":
    sys.exit(main())
