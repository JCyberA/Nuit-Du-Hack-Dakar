# Mirror Gate — writeup

**Category:** Responder
**Desription:**
Orion Portal, fuite de données

Une partie de notre export client interne est apparue sur un forum public. Notre seule fonctionnalité publique qui récupère d'autres sites est l'aperçu de lien, utilisé par le marketing pour les actualités partenaires (par exemple http://news.portal.test/).

Vous êtes l'administrateur système de garde. Trouvez toutes les faiblesses qui ont permis cela et corrigez-les. Les aperçus du marketing et le portail doivent continuer à fonctionner.

Accès
SSH: admin : M1rror_G8te26!


## Summary

The Orion portal's link preview feature, meant to only fetch a partner's news, actually accepted any address. That let it reach internal services normally unreachable from outside: an admin panel protected by a default password, an overly open access path to containers, and a configuration file holding passwords in plain text.

## What the investigation shows

```bash
admin@orion-portal:~$ ss -tlnp
LISTEN  0  128  127.0.0.1:9000  ...  users:(("gunicorn",...))   # the admin panel
LISTEN  0  128  0.0.0.0:8000    ...  users:(("gunicorn",...))   # the portal

root@orion-portal:/home/admin# curl -s 'http://localhost:8000/preview?url=http://127.0.0.1:9000/'
{"excerpt":"ORION-ADMIN ORION-ADMIN Internal admin panel. The API needs a login.","status":200,"title":"ORION-ADMIN","url":"http://127.0.0.1:9000/"}
root@orion-portal:/home/admin# 
```

The admin panel only listens on the machine's own address, so it should be unreachable from outside. But asking the portal's link preview to fetch that same internal address, it obeys without checking that it isn't the legitimate partner: this is server-side request forgery, the server is tricked into fetching an address on the attacker's behalf.

![Screenshot: the link preview returning the internal admin panel's content](image/01-ssrf-preview.png)

```bash
root@orion-portal:/home/admin# curl -s -u admin:admin http://127.0.0.1:9000/api/summary
{"customers":[{"email":"amadou@orion-portal.ndh","id":1,"name":"Amadou Ndiaye","plan":"gold"},{"email":"fatou@orion-portal.ndh","id":2,"name":"Fatou Sow","plan":"silver"},{"email":"moussa@orion-portal.ndh","id":3,"name":"Moussa Diop","plan":"gold"},{"email":"awa@orion-portal.ndh","id":4,"name":"Awa Ba","plan":"bronze"}],"marker":"ORION-ADMIN"}
```
The admin panel accepts the default installation login, `admin` / `admin`.

![Screenshot: the admin panel answering to the default login](image/02-panneau-admin.png)

## Weaknesses found and how they were fixed

### 1. Unrestricted link preview

The feature checked neither the requested address nor the redirects it followed. Fixed to resolve each address and refuse loopback, link-local and unspecified targets, and to apply the same check to every redirect followed, so the legitimate partner preview (`http://news.portal.ndh/`) keeps working.

Vulnerable code
```python
@app.get("/preview")
def preview():
    url = request.args.get("url", "")
    if not url.startswith(("http://", "https://")):
        return jsonify(error="give an http or https address"), 400
    try:
        reply = requests.get(url, timeout=5, allow_redirects=True, headers={"User-Agent": "OrionPreview/1.0"})
    except requests.RequestException:
        return jsonify(error="could not fetch that address"), 502
    html = reply.text[:200000]
    found = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)).strip()
    return jsonify(url=url, status=reply.status_code, title=found.group(1).strip() if found else "", excerpt=text[:300])
```


Correction
```python
import ipaddress
import socket
from urllib.parse import urlparse, urljoin

MAX_HOPS = 5


def _allowed(url):
    """True only when every address the host resolves to is not loopback, link-local or unspecified."""
    parts = urlparse(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            return False
    return True


@app.get("/preview")
def preview():
    url = request.args.get("url", "")
    if not url.startswith(("http://", "https://")):
        return jsonify(error="give an http or https address"), 400
    current = url
    try:
        for _ in range(MAX_HOPS + 1):
            if not _allowed(current):
                return jsonify(error="that address is not allowed"), 400
            reply = requests.get(current, timeout=5, allow_redirects=False,
                                 headers={"User-Agent": "OrionPreview/1.0"})
            if reply.is_redirect or reply.is_permanent_redirect:
                current = urljoin(current, reply.headers.get("Location", ""))
                continue
            break
        else:
            return jsonify(error="too many redirects"), 502
    except requests.RequestException:
        return jsonify(error="could not fetch that address"), 502
    html = reply.text[:200000]
    found = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)).strip()
    return jsonify(url=url, status=reply.status_code, title=found.group(1).strip() if found else "", excerpt=text[:300])
```

Restart the service
```bash
admin@orion-portal:~$ sudo supervisorctl restart portal
```

![Screenshot: the fixed preview refusing the internal address](image/03-correction-ssrf.png)

### 2. Default password on the admin panel

The panel's admin account still used its installation password.

```bash
admin@orion-portal:~$ sudo adminpanel-passwd admin 'Panel-Str0ng-Pw26!'
password updated for admin
admin@orion-portal:~$ 
```

### 3. Overly open access to containers

The technical file that controls containers was readable and writable by accounts that have no need for it, which amounts to giving them control of the whole machine.

```bash
admin@orion-portal:~$ ls -l /var/run/docker.sock
srw-rw-rw-. 1 root docker 0 Nov 26 23:24 /var/run/docker.sock
admin@orion-portal:~$ id portal
uid=999(portal) gid=999(portal) groups=999(portal),1002(docker)
admin@orion-portal:~$ 
admin@orion-portal:~$ curl -s --unix-socket /var/run/docker.sock http://localhost/containers/json | python3 -m json.tool
[
    {
        "Id": "b7e2f1a4c9d80000000000000000000000000000000000000000000000000000",
        "Names": [
            "/orion-db"
        ],
        "Image": "orion/db:1",
        "ImageID": "sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "Command": "docker-entrypoint.sh mariadbd",
        "Created": 1794957899,
        "Ports": [
            {
                "PrivatePort": 3306,
                "Type": "tcp"
            }
        ],
        "Labels": {
            "com.orion.role": "database"
        },
        "State": "running",
        "Status": "Up 9 days",
        "HostConfig": {
            "NetworkMode": "orion_default"
        },
        "NetworkSettings": {
            "Networks": {
                "orion_default": {
                    "IPAddress": "172.19.0.2"
                }
            }
        },
        "Mounts": [
            {
                "Type": "volume",
                "Name": "orion_db_data",
                "Destination": "/var/lib/mysql"
            }
        ]
    },
    {
        "Id": "f03a8e715bd20000000000000000000000000000000000000000000000000000",
        "Names": [
            "/orion-export"
        ],
        "Image": "orion/export:1",
        "ImageID": "sha256:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "Command": "python3 export_worker.py",
        "Created": 1794958019,
        "Ports": [],
        "Labels": {
            "com.orion.role": "batch"
        },
        "State": "running",
        "Status": "Up 9 days",
        "HostConfig": {
            "NetworkMode": "orion_default"
        },
        "NetworkSettings": {
            "Networks": {
                "orion_default": {
                    "IPAddress": "172.19.0.3"
                }
            }
        },
        "Mounts": []
    }
]

```
Solution:
Change the file permission and ownership so only root and members of docker can use the socket
```bash
admin@orion-portal:~$ sudo chown root:docker /var/run/docker.sock
admin@orion-portal:~$ sudo chmod 660 /var/run/docker.sock
```
the web user portal was in the docker group - remove it because an attacker who takes over the web app would have used it.
```bash
admin@orion-portal:~$ sudo gpasswd -d portal docker
Removing user portal from group docker
admin@orion-portal:~$ ls -l /var/run/docker.sock
srw-rw----. 1 root docker 0 Nov 26 23:24 /var/run/docker.sock
admin@orion-portal:~$ 
```
![Screenshot: third fix applied](image/third_fix.png)

### 4. Passwords in plain text in a configuration file

A file holding several internal passwords was readable by any account on the machine.

```bash
admin@orion-portal:~$ ls -l /srv/portal/.env
-rw-r--r-- 1 root root ... /srv/portal/.env
admin@orion-portal:~$ sudo mariadb
MariaDB [(none)]> ALTER USER 'orion'@'localhost' IDENTIFIED BY 'Orion-New-Pw26!'; FLUSH PRIVILEGES;
MariaDB [(none)]> exit
admin@orion-portal:~$ sudo sed -i 's#^DB_PASS=.*#DB_PASS=Orion-New-Pw26!#' /srv/portal/.env
admin@orion-portal:~$ sudo chown portal:portal /srv/portal/.env
admin@orion-portal:~$ sudo chmod 600 /srv/portal/.env
admin@orion-portal:~$ sudo supervisorctl restart portal
```

![Screenshot: the four weaknesses fixed](image/04-correction.png)

## Verification

All four checks on the verification page pass green, and both the marketing previews and the portal stayed available throughout the operation.

![Screenshot: all four verification checks green](image/05-verification-ok.png)

## Flag

`NDH{...}` (shown as an example only; each instance has its own flag)

## Tools used

- `curl` to test the link preview and internal services
- `ss`, `ps`, `id` to spot local ports, programs and group membership
- `ls -l` to check file permissions
- `adminpanel-passwd` to change the panel's password
- `mariadb` to change the compromised database password, `supervisorctl` to restart the portal
