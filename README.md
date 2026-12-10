# IP Allow-List Manager

A Python tool that keeps an IP allow list for restricted content up to date. It removes addresses that should no longer have access, and makes a backup and an audit trail every time it runs.

It started as a lab in the **Google Cybersecurity Professional Certificate** ("Automate Cybersecurity Tasks with Python"; I scored 100% on the graded portfolio activity). I then extended it with features a real security team would need.

## Scenario

A healthcare organisation restricts access to patient records by IP address. When employees change roles, their IPs must be removed from `allow_list.txt`. Doing this by hand is slow and easy to get wrong, so this script automates it.

## What I added beyond the course lab

- **Validation:** every entry is checked with Python's `ipaddress` module, and invalid values are reported instead of silently written.
- **Backup:** a `.bak` copy is made before the file changes.
- **Audit log:** each removal is logged with a UTC timestamp, which supports accountability and compliance.
- **Dry-run mode:** preview the changes before applying them.
- **Duplicate removal** and reporting of revoked IPs that weren't on the list.
- **Unit tests.**

## Usage

```bash
python3 update_allowlist.py allow_list.txt remove_list.txt --dry-run
python3 update_allowlist.py allow_list.txt remove_list.txt
```

```
Allow list entries : 10
Removed            : 2 -> 192.168.97.225, 192.168.158.170
Not on allow list  : 192.168.201.40, 192.168.58.57
Remaining          : 8
Updated allow_list.txt (backup: allow_list.txt.bak, audit: audit.log)
```

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

## Core algorithm

```python
for ip in allow:
    if ip in remove:
        removed.append(ip)
    elif ip not in seen:
        updated.append(ip)
        seen.add(ip)
```

## Skills demonstrated

Python file handling · parsing · input validation · access-control management · audit logging · least privilege · unit testing

*All IP addresses in this repository are private, example addresses.*
