# kali-guard

A read-only security audit tool for Kali Linux, written in Bash.

## Checks
- Extra UID 0 accounts and empty passwords
- SSH server settings
- Firewall rules
- Ports listening beyond localhost
- /etc/shadow permissions, world-writable files, SUID files not owned by a package
- Failed SSH logins in the last 24 hours

## Run
```bash
chmod +x kali-guard.sh
sudo ./kali-guard.sh
```
Reports are saved as text and HTML in `reports/`. Use `-o DIR` to change the folder.

## Limitations
The checks are basic and the score is a simple pass ratio. A clean result does not prove the system is secure.
