# Finals PwnDoc — Quick How-To

This is the **working findings-only setup from the old package**, with just the Finals name and Georgia Pro 12 pt formatting. No Docker installer or big wrapper script.

## First: start PwnDoc

If PwnDoc is already running, skip this step. Otherwise, on Kali:

```bash
cd ~/pwndoc/pwndoc
./pwndoc-cli up
```

If you use a different PwnDoc checkout, change the folder accordingly. **Do not run `chmod`, `chown`, delete Docker volumes, or reinstall Docker just to update the report template.**

Check PwnDoc in your browser at `https://localhost:8443`.

## Configure Finals

Keep `setup_finals_pwndoc.py` and `Finals_PwnDoc_Template.docx` in the **same directory**. Open a terminal there and run:

```bash
python3 setup_finals_pwndoc.py
```

That's all. The script checks the template first, then connects to your **already running** PwnDoc and prompts for your admin username, password (hidden input), and TOTP if applicable. No hardcoded credentials.

The script uploads/updates the `Finals` template, ensures the original finding custom fields exist, creates/updates the `Finals` audit type, and sets the critical-red / high-orange / medium-yellow / low-green / informative-white CVSS header colors. It does **not** recreate audits, install Docker, wipe the database, or change the PwnDoc source checkout.

For a new audit, choose audit type **Finals**. Your older audits can remain as they are.

## Teammate IP

After setup, the script shows detected IP addresses and asks which IPv4 address teammates should use. Enter your Kali host's **actual LAN/competition IP**, or press Enter to skip. This is an address for teammates to visit; **the setup script does not change Docker's port binding**. Confirm another teammate can reach `https://YOUR-KALI-IP:8443` (your firewall / networking must allow it).

If you get stuck, check the frontend's port mapping with:

```bash
docker ps
```

## Quick sanity check

Create a test audit with type **Finals**. Add one finding with CVSS severity, business-risk fields, description, observation (business impact), remediation, and a PoC screenshot. Download the report and check that the title, score, body text, evidence, and color came across. Blank PwnDoc fields will show blank in the exported Word report.

The report uses **Georgia Pro 12 pt** in the template. Rich text inserted by PwnDoc may retain formatting from its editor; check the final DOCX if you need absolutely consistent font sizing.

## If something breaks

```bash
# Is Docker running, and are its PwnDoc containers up?
docker ps

# Is Compose available?
docker compose version

# Recent backend errors, especially report download errors
docker logs --tail 100 pwndoc-pwndoc-backend-1

# Check the Finals configuration without making changes
python3 setup_finals_pwndoc.py --verify-only
```

If you see an error because PwnDoc isn't running, start PwnDoc first, then rerun the setup script. For a template check without connecting to PwnDoc, you can run `python3 setup_finals_pwndoc.py --preflight-only`.

## Backups

The Python script backs up certain existing PwnDoc settings before it changes them in `.pwndoc-finals-findings-backup/`. **Those JSON files are configuration backups, not a complete MongoDB backup.** Keep a separate backup of your PwnDoc data before competition day.

## What this package does *not* do

It is a **reporting configuration script, not a fresh-install script**. You'll need a working PwnDoc server and Docker/Compose installed already. It intentionally leaves your main Finals report and inject template alone.
