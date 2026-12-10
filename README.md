# pbi_enum.py

Validate which email addresses exist in an Entra ID (Azure AD) tenant using
Power BI's unauthenticated account-status endpoint.

The technique is from SRA Labs:
<https://labs.sra.io/posts/powerbi_enum/>. Power BI exposes a pre-auth
endpoint that reports whether an email maps to an existing account, so you can
enumerate valid users **without ever attempting a login** — meaning no
password guesses, no failed sign-ins, and no account-lockout risk.

```
POST https://api.powerbi.com/AADRedirect/public/email/accountStatus
{"emailAddress": "user@org.com"}
```

| Response | Meaning |
|---|---|
| `200` + `{"accountExists":true}` | The account exists |
| `404` | No such user |
| `500` + `AADEmailAccountStatusFailed` | The domain has no Microsoft tenant |

> [!WARNING]
> **For authorised security testing only.** Only run this against
> organisations you have written permission to test. Enumerating accounts at
> an organisation you are not authorised to assess may be illegal in your
> jurisdiction. You are responsible for how you use it.

---

## Requirements

- Python 3.8+
- Standard library only — no `pip install` needed.

## Install

```bash
git clone https://github.com/sazer007/pbi_enum.git
cd pbi_enum
chmod +x pbi_enum.py
```

## Usage

Check a list of addresses from a file (one per line):

```bash
python3 pbi_enum.py emails.txt
```

Or generate the addresses on the fly with a pattern and a numeric range,
instead of building a huge file:

```bash
python3 pbi_enum.py --pattern 'f{n:06d}@exampleorg.com' --range 0-999999
```

That tries `f000000@exampleorg.com` through `f999999@exampleorg.com`.

Valid addresses are printed to stdout and written to the output file as they
are found, so a crash or Ctrl-C never loses results. Progress goes to stderr,
so `> file` captures only the valid addresses.

## How addresses are generated

- `--pattern` is the address template; `{n}` is where the number goes.
- `{n:06d}` pads the number to 6 digits (`f000000`). You can instead write a
  plain `{n}` and let leading zeros in `--range` set the width.
- `--range START-END` is the number span, inclusive. `0-999999` and
  `000000-999999` are equivalent; the second also pads a plain `{n}` to 6
  digits.

```bash
# These two are equivalent:
python3 pbi_enum.py --pattern 'f{n:06d}@exampleorg.com' --range 0-999999
python3 pbi_enum.py --pattern 'f{n}@exampleorg.com'     --range 000000-999999
```

## Reliability features

- **Jitter** between requests (default 0.5–3.0 s).
- **Short timeout** (default 3 s), after which a request is retried.
- **Exponential backoff + jitter** on timeouts, `429`/`503`, and connection
  errors. Honours `Retry-After`. Pauses for a long cool-down after repeated
  throttling and aborts if the endpoint stays unhealthy — so you can leave a
  long run unattended.
- **Resume**: every result is logged to a CSV; `--resume` skips addresses
  already checked, so an interrupted run picks up where it left off.
- **Dead-domain short-circuit**: once a domain returns "no tenant", the rest
  of its addresses are skipped.
- **Per-domain canary**: before the first address on a domain, a random
  non-existent address is checked. If that comes back valid, the domain
  answers "valid" for everything (catch-all), and its hits are flagged as
  unreliable and kept out of the valid-output file.

## Options

| Flag | Default | Description |
|---|---|---|
| `emails` | — | File of addresses, one per line (omit when using `--pattern`) |
| `--pattern PATTERN` | — | Generate addresses; `{n}` is the number, e.g. `'f{n:06d}@org.com'` |
| `--range START-END` | — | Number range for `--pattern`, inclusive |
| `-o, --output FILE` | `valid_emails.txt` | Where valid addresses are written |
| `--log FILE` | `pbi_results.csv` | CSV log of every result (drives `--resume`) |
| `--resume` | off | Skip addresses already resolved in `--log` |
| `--min-delay S` | `0.5` | Minimum delay between requests |
| `--max-delay S` | `3.0` | Maximum delay between requests |
| `--timeout S` | `3.0` | Per-request timeout |
| `--retries N` | `4` | Retries per address on timeout/throttle |
| `--backoff S` | `5.0` | First backoff wait; doubles each retry |
| `--max-backoff S` | `120.0` | Cap on a single backoff wait |
| `--cooldown-after N` | `5` | Consecutive throttles before a long cool-down |
| `--cooldown S` | `300.0` | Cool-down length |
| `--abort-after N` | `15` | Consecutive throttles before giving up |
| `--no-canary` | off | Skip the per-domain catch-all check |
| `--proxy URL` | — | HTTP(S) proxy, e.g. `http://127.0.0.1:8080` (Burp) |
| `-k, --insecure` | off | Skip TLS verification (use only with `--proxy`) |
| `-A, --user-agent UA` | browser UA | Override the User-Agent header |

## Examples

Fixed 0.5 s delay over a sub-range, resumable:

```bash
python3 pbi_enum.py --pattern 'f{n:06d}@exampleorg.com' --range 200000-500000 \
  --min-delay 0.5 --max-delay 0.5 -o valid.txt --resume
```

Route through Burp for inspection:

```bash
python3 pbi_enum.py emails.txt --proxy http://127.0.0.1:8080 -k
```

## Output files

- **`valid_emails.txt`** (`-o`) — confirmed addresses, one per line.
- **`pbi_results.csv`** (`--log`) — every result, with columns
  `timestamp, email, result, http_status, detail`. Keep a separate log file
  per campaign so `--resume` counts stay accurate.

## Notes and caveats

- **Confirm the username format first.** A numeric sweep like `f000000@` only
  makes sense if that is how the tenant names accounts. If the format is
  `first.last@` or `flast@`, a name-based list will land far more hits than a
  numeric range.
- **Rate limits.** The upstream endpoint's limits are not documented. The
  backoff defaults are deliberately cautious; watch the first few thousand
  requests and adjust. A flat delay (`--min-delay 0.5 --max-delay 0.5`) is more
  detectable than the jittered default.
- **Patching.** Microsoft may change or remove the endpoint. If every address
  suddenly returns an error or an unexpected response, check that first.

## License

MIT — see [LICENSE](LICENSE).
