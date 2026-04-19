# AutoReconX v2.0 — Web Intelligence Scanner

Modular Python CLI for **authorized** web reconnaissance. v2.0 is **terminal-only** and runs in **continuous mode** — no reports are written to disk.

## Features
- DNS resolution (multi-IP)
- URL vs IP accessibility comparison (with Host header)
- Web server / `X-Powered-By` detection
- CMS detection (WordPress, Joomla, Drupal, Shopify, …)
- Port scanning (Nmap with multithreaded socket fallback)
- Subdomain enumeration (Sublist3r if installed, else wordlist brute-force)
- Continuous scanning loop — scan target after target until you exit
- Clean colored output via `rich`

## Install
```bash
cd AutoReconX
pip install -r requirements.txt
# Optional:
sudo apt install nmap
pip install sublist3r
```

## Usage
```bash
python3 main.py                    # interactive: prompts for first target
python3 main.py example.com        # scan one, then prompt for next
python3 main.py example.com --quick --no-subs
```

After each scan you'll be prompted:
```
Enter next URL (or type 'exit' to stop):
```
Type `exit`, `quit`, `stop`, or `q` to leave.

## Flags
| Flag | Purpose |
|------|---------|
| `--quick` | Top-100 ports + smaller subdomain wordlist |
| `--no-ports` | Skip port scan |
| `--no-subs` | Skip subdomain enumeration |
| `--no-sublist3r` | Force wordlist brute-force |
| `-t / --threads N` | Worker threads (default 50) |
| `--timeout N` | HTTP timeout seconds (default 10) |

## Ethics
**Authorized use only.** Scan only systems you own or have explicit written permission to test.
