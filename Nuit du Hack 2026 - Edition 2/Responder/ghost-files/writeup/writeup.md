# Ghost Files - writeup

**Category:** Responder
**Author:** Simple0x0
**Points:** 200
**Description:**
Atlas Logistics, security alert
Our monitoring flagged unusual night-time requests to our intranet server. We believe the attacker may now hold sensitive company data.

You are the sysadmin on duty. Find out what was exposed and fix it, without taking the portal offline.

Access
SSH: admin : Gh0st_F1les26@

## Summary

Atlas Logistics' intranet server mistakenly served the technical folder used to track code versions, normally private. That made it possible to reconstruct the project's history and find a database password in it that had never been changed. Another web server configuration mistake also let a slightly altered address escape the intended public folder and reach a sensitive backup file.

## What the investigation shows

```bash
less /var/log/nginx/access.log
```

The web server log shows a series of requests from the same address, ending with three successful responses: one on the technical version-tracking folder, and another on a backup file located outside the normal public folder.

![Screenshot: excerpt from the log showing the attacker's successful requests](image/01-journal-acces.png)

By fetching this exposed technical folder, the entire code history can be reconstructed, including files that have since been deleted. One of them held a database password, which remained valid despite being removed from the current repository.

![Screenshot: the code history revealing the deleted password](image/02-historique-mdp.png)

## Weaknesses found and how they were fixed

### 1. Version-tracking (`.git`) folder publicly accessible

The web server served the technical folder used to track code versions with no restriction, exposing its entire history. Access to this folder was blocked.

One option would be to remove the folder completely. However, since the version history is useful to keep around, the chosen fix instead blocks access to it from `/etc/nginx/sites-available/atlas`:

```nginx
location ~ /\.git {
    deny all;
    return 404;
}
```

```bash
sudo nginx -t
```

![Screenshot: the .git block added to the nginx site configuration, and the config test passing](image/03-git_nginx_block.png)

### 2. Database password left behind in the history

Even after the file holding it was removed, the password remained visible in the version history, and was still valid. It was changed both in the database and in the service's configuration.

As root, log in and change the password:

```bash
mysql
```
```sql
ALTER USER 'atlas_app'@'localhost' IDENTIFIED BY 'Atlas&2026db'
```

Then update the password in the env file:

```bash
nano /etc/atlas/atlas.env
```

![Screenshot: the new password set in the database and in atlas.env](image/04-DB_update.png)

After the change, nginx needs to be reloaded to apply the configuration. However, the `systemctl` command doesn't exist on this server:

```bash
root@atlas-intranet:/srv/www# sudo systemctl reload nginx
sudo: systemctl: command not found
root@atlas-intranet:/srv/www#
```

Searching the file system, we find the start and restart scripts:

```bash
admin@atlas-intranet:~$ ls /usr/local/bin
atlas-portal-restart  atlas-start.sh

admin@atlas-intranet:~$ cat /usr/local/bin/atlas-portal-restart
#!/bin/sh
# Starts (or restarts) the portal. This machine has no systemd, so this is what restarting
# atlas-portal means here.
pkill -f 'gunicorn.*app:app' 2>/dev/null || true
sleep 1
set -a; . /etc/atlas/atlas.env; set +a
cd /srv/app
runuser -u atlas --preserve-environment -- /usr/bin/gunicorn --bind 127.0.0.1:8000 --workers 2 app:app >/var/log/atlas-portal.log 2>&1 &
admin@atlas-intranet:~$
```

Restarting the service:

```bash
admin@atlas-intranet:~$ sudo atlas-portal-restart
admin@atlas-intranet:~$
```

At this point, two of the three fixes are in place:

![Screenshot: the two fixes applied](image/05-two_correction.png)

### 3. Configuration mistake letting requests escape the intended folder

A web server rule, written without a trailing separator, let a slightly altered address reach files outside the intended public folder, including a database backup.

![Screenshot: the vulnerable `/assets` location block in the nginx configuration](image/06-nginx-config.png)

Fixed by adding the missing `/` to the location path in `/etc/nginx/sites-available/atlas`:

```nginx
location /assets/ {
        alias /srv/www/assets/;
    }
```

```bash
admin@atlas-intranet:/srv/www$ sudo nginx -t
nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
nginx: configuration file /etc/nginx/nginx.conf test is successful
admin@atlas-intranet:/srv/www$ ls
assets  backup  index.html  news.html
admin@atlas-intranet:/srv/www$ cd backup/
admin@atlas-intranet:/srv/www/backup$ ls
atlas_dump.sql
admin@atlas-intranet:/srv/www/backup$ file atlas_dump.sql
atlas_dump.sql: ASCII text
admin@atlas-intranet:/srv/www/backup$ rm atlas_dump.sql
admin@atlas-intranet:/srv/www/backup$
```

## Verification

All three checks on the verification page pass green, and the intranet portal stayed online throughout the operation.

![Screenshot: all three verification checks green](image/07-verification-ok.png)

## Flag

`NDH{...}` (shown as an example only; each instance has its own flag)

## Tools used

- `less` to read the web server log
- `file` to confirm the backup was a real readable dump before removing it
- `git` to explore the code history
- the `mysql` client to change the compromised password
- `nano` to edit the nginx configuration and the env file, `nginx -t` to check it before reload
- `atlas-portal-restart` to restart the portal (this machine has no `systemctl`)
