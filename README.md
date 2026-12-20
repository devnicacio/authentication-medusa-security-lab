# Medusa Authentication Audit Lab

Small, bounded authentication checks for an isolated Kali and vulnerable-VM lab. The project covers FTP password guessing, the DVWA Brute Force exercise, and SMB user enumeration followed by sequential password spraying.

Use these files only against systems you own or are explicitly authorized to test. The runner accepts one IPv4 target in a configured private RFC1918 subnet, caps each run at 200 credential attempts, uses one Medusa thread, and requires an explicit `--confirm-lab` flag for network operations.

## Lab setup

1. Connect Kali and the vulnerable VM to the same VirtualBox host-only network. Do not bridge the vulnerable VM to a public or production network.
2. Set fixed, private IPv4 addresses for the VMs and confirm they can reach one another.
3. Install Medusa and enum4linux-ng on Kali. The user running the script also needs Python 3.
4. Copy `.env.example` to `.env`, set the host-only CIDR and target addresses, then protect the local configuration:

   ```bash
   cp .env.example .env
   chmod 600 .env
   ```

5. Keep the included wordlists small. For SMB, run user enumeration first and edit `wordlists/smb-users.txt` with the names discovered in your lab.
6. For DVWA, log in through the browser, set **DVWA Security** to **Low**, and open **Vulnerabilities → Brute Force**. Copy the value of the `PHPSESSID` cookie from that browser session into `DVWA_PHPSESSID` in `.env`. Never commit `.env` or share the session cookie.

The web scenario targets DVWA's `/vulnerabilities/brute/` exercise. The main DVWA login page has a per-session CSRF token; Medusa's static form module does not fetch a fresh token for each attempt. The exercise endpoint at Low security has the stable GET form used here.

## Run

Run a local configuration check first. It does not send traffic to the target:

```bash
python3 scripts/labctl.py check
```

Then run one scenario at a time, after confirming the target is isolated and in scope:

```bash
python3 scripts/labctl.py ftp --confirm-lab
python3 scripts/labctl.py dvwa --confirm-lab
python3 scripts/labctl.py smb-enum --confirm-lab
python3 scripts/labctl.py smb-spray --confirm-lab
```

The SMB spray submits one candidate password across the listed users per Medusa run, then waits `SPRAY_DELAY_SECONDS` before the next password. This makes the sequence easier to inspect and avoids a large combined credential run. If anonymous enumeration is denied, record that outcome in your own course submission and use only accounts created for the lab.

Output is written under `artifacts/`. These files may contain attempted or discovered credentials and are ignored by Git. Review logs locally and do not publish credentials or session cookies.

When Medusa reports an `ACCOUNT FOUND`, validate that one result with the service's normal client inside the lab: log in with `ftp <target-ip>` for FTP, or `smbclient -L //<target-ip> -U <username>` for SMB and enter the password at the prompt. The DVWA exercise shows a welcome message on a successful pair. SMB authentication can succeed even when the account has no access to a particular share.

## Validation status

The scripts have only received local syntax and configuration checks in this repository; no FTP, DVWA, or SMB scenario has been executed or integration-tested. Do not treat the example configuration or wordlists as evidence of a successful login. Record actual outcomes and screenshots only after running the isolated lab yourself.

## Mitigations to apply

- **FTP:** disable FTP where possible; use SFTP or FTPS, unique credentials, and source-address restrictions.
- **Web login:** enforce rate limits and lockouts, use MFA, store passwords with a modern password hash, and retain CSRF protection.
- **SMB:** disable SMBv1 and guest access, restrict SMB to trusted network segments, enforce strong unique passwords and account lockout, and monitor failed logons.

## Scope and limits

- Only IPv4 literals inside a private `LAB_CIDR` are accepted; DNS names and public addresses are rejected.
- `LAB_CIDR` must be RFC1918 and no broader than `/16`. Each scenario targets a single host.
- Each run is capped at 200 candidate combinations, with one Medusa thread. The SMB spray adds a delay between password rounds.
- The runner does not install or configure VMs, change DVWA security settings, fabricate results, or claim that a run succeeded. A Medusa exit status alone is not proof of valid credentials; inspect the saved output.

## References

- [Medusa web-form module options](https://sources.debian.org/src/medusa/2.2-7/src/modsrc/web-form.c) — GET/POST form fields, failure signal, and custom headers.
- [Medusa SMBNT module](https://github.com/jmk-foofus/medusa/blob/master/src/modsrc/smbnt.c) — SMB module behavior and options.
- [DVWA Brute Force low-security source](https://github.com/digininja/DVWA/blob/master/vulnerabilities/brute/source/low.php) — GET-based username/password exercise.
- [enum4linux-ng on Kali](https://www.kali.org/tools/enum4linux-ng/) — package and user enumeration options.
