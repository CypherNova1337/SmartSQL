# SmartSQL

An SQL injection tool that watches how the target blocks it, and changes approach.

![license](https://img.shields.io/badge/license-MIT-blue?style=flat-square)
![python](https://img.shields.io/badge/python-3.8%2B-3776AB?style=flat-square)

## Overview

You know the routine. Parameter looks injectable, you point a scanner at it,
the WAF blocks everything. So you pick a tamper script, run it again, get
blocked again, try another one, and repeat until something lands or you give
up. That back and forth is the slow part.

SmartSQL does that part for you. It sends a payload, looks at what the target
did with it, and changes course. Blocked means more obfuscation. Throttled
means slow down. Still blocked means change up the request and try a
different shape. You don't have to guess the right tamper up front.

Once it confirms an injection it does the normal extraction (databases,
tables, columns, rows) through whatever technique worked.

## Why

- It adjusts while it runs, no picking tampers ahead of time.
- Backs off when it gets throttled instead of walking into a block.
- Boolean, error, time and union based, used as the target allows. That
  includes ORDER BY and LIKE spots that a lot of payload lists miss.
- Swaps request identity if the target starts recognising it.
- Doesn't just detect, it pulls the data too once it has a hit.
- Won't call a page injectable on UNION unless it can prove the input
  actually reaches the query.

## Install

```bash
git clone https://github.com/CypherNova1337/SmartSQL
cd SmartSQL
pip install .
```

Needs Python 3.8 or newer.

## Usage

Mark the injection point with `*`:

```bash
smartsql -u 'https://shop.example/item?id=*'
```

It works out what the target does, finds a technique that survives, and tells
you what it found.

**Test a POST body**

```bash
smartsql -u https://shop.example/search --data 'q=*&page=1'
```

**Keep a session**

```bash
smartsql -u 'https://shop.example/account?id=*' -c 'session=abc123'
```

**Pull data once you have a hit**

```bash
smartsql -u 'https://shop.example/item?id=*' --dbs
smartsql -u 'https://shop.example/item?id=*' --tables -D shop
smartsql -u 'https://shop.example/item?id=*' --dump -D shop -T users --max-rows 20
```

**Stay quiet**

```bash
smartsql -u 'https://shop.example/item?id=*' --delay 2 --jitter 3 --random-agent
```

**Watch it adapt**

```bash
smartsql -u 'https://shop.example/item?id=*' -v
```

`-v` streams the adaptation events, what got blocked and what it tried next.
Useful for understanding a WAF rather than just beating it.

**Through Burp**

```bash
smartsql -u 'https://shop.example/item?id=*' --proxy http://127.0.0.1:8080
```

## Options

| Flag | Default | What it does |
|---|---|---|
| `-u` | | Target URL; `*` marks the injection point |
| `--data` | | POST body, form-encoded; implies POST |
| `-m` | | Override the HTTP method |
| `-H` | | Extra header, `Name: value` |
| `-c` | | Cookie header |
| `--technique` | `BETU` | Techniques to try: **B**oolean, **E**rror, **T**ime, **U**nion |
| `--time-delay` | | Delay used by time-based tests |
| `--no-waf` | off | Skip WAF detection |
| `--max-columns` | | Cap on the UNION column search |
| `--delay` | `0` | Base delay between requests |
| `--jitter` | `0` | Random extra delay, 0 to J |
| `--random-agent` | off | Rotate User-Agent per request |
| `--timeout` | | Per-request timeout |
| `--proxy` | | Proxy URL, e.g. Burp |
| `-k` | off | Skip TLS verification |
| `--list-tampers` | | List tamper scripts and exit |
| `-v` | off | Stream adaptation events |

**Data extraction** (after a confirmed hit): `--banner`, `--current-user`,
`--current-db`, `--dbs`, `--tables`, `--columns`, `--dump`, with `-D`, `-T`,
`-C` and `--max-rows` to narrow it.

## Notes

- Time-based is slow and lies on a bad connection. If the network jitters,
  `--time-delay` needs raising or you'll get false positives from latency.
- `--dump` reads real data. On a live system that's someone's personal
  information. Pull the minimum that proves the finding - `--max-rows 5` is
  usually plenty for a report.
- **Adapting means more requests.** It is noisier than a tool that gives up
  early. `--delay` and `--jitter` when that matters.
- A WAF that blocks everything isnt a clean bill of health. It means the
  edge held, not that the query is safe. The bug may still be there for someone
  coming from a trusted network.

## Authorised use

Only run this against systems you own or have explicit written permission to
test. Unauthorised SQL injection is a criminal offence in most jurisdictions.

## License

MIT, see [LICENSE](LICENSE).
