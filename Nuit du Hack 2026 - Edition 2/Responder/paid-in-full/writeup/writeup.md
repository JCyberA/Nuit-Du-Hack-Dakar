# Paid in Full - writeup

**Category:** Responder
**Auteur :** Simple0x0
**Points :** 200
**Description :**
KioskPay, rapport d'incident

La finance a trouvé des commandes marquées payées sans paiement bancaire correspondant. Un compte client dispose désormais des droits administrateur. La clé API de notre partenaire est apparue sur un site de collage public.

Vous êtes le développeur de garde. Découvrez comment c'est arrivé et corrigez le code. L'API continue de servir du trafic en direct pendant que vous travaillez, ne la coupez donc pas.

Accès
SSH: dev : Full@Pa1d2026


## Summary

Three flaws in the KioskPay payment API's code let orders be marked as paid with no real payment, let a customer account grant itself administrator rights through a plain profile form, and exposed a partner's secret key written in plain text in the source code.

## Weaknesses found and how they were fixed

### 1. Signature verification always accepted

```bash
dev@kioskpay-api:~$ ls
dev@kioskpay-api:~$ id
uid=1000(dev) gid=1000(dev) groups=1000(dev)
dev@kioskpay-api:~$ cd /srv/
dev@kioskpay-api:/srv$ ls
payhook
dev@kioskpay-api:/srv$ cd payhook/
dev@kioskpay-api:/srv/payhook$ ls
README.md  __pycache__  app.py  models.py  settings.py
dev@kioskpay-api:/srv/payhook$ 

dev@kioskpay-api:~$ grep -n "def verify_signature" -A3 /srv/payhook/app.py
def verify_signature(body, signature):
    return True   # TODO re-enable once provider test mode is fixed
```

The function meant to verify that payment notifications really came from the partner bank does no real check at all: it always answers "valid", no matter what.

![Screenshot: the signature verification function always returning true](image/01-signature-code.png)

When verifying git log, we noticed that this function previously existed but was removed. 

![Screenshot: the git log showing the removed signature check](image/02-signature_git_log.png)

So we fixed it by writing back the code

```bash
nano /srv/payhook/app.py

def verify_signature(body, signature):
    expected = hmac.new(settings.WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={expected}", signature or "")
```
![Screenshot: the corrected signature check](image/03-signature_correction.png)

Verification
![Screenshot: first fix applied](image/04-first_fix.png)


### 2. Overly permissive profile update
The description says that customers can now have admin privileges. Going through the README, we can created an account and try changing the role.

```bash
dev@kioskpay-api:/srv/payhook$ curl -s -X POST http://localhost:8000/api/register  -H 'Content-Type: application/json' -d '{"username":"Simple0x0","password":"Simple0x012","display_name":"Simple0x0","email":"Simple0x0@simple.com"}'
{"id":6,"username":"Simple0x0"}
dev@kioskpay-api:/srv/payhook$ 

dev@kioskpay-api:/srv/payhook$ curl -s -X POST http://localhost:8000/api/login  -H 'Content-Type: application/json' -d '{"username":"Simple0x0","password":"Simple0x012"}'
{"token":"85b3b3d10548ecd1ad25b5bced5dd6bd"}
dev@kioskpay-api:/srv/payhook$ 

dev@kioskpay-api:/srv/payhook$ curl -s http://localhost:8000/api/me -H "Authorization: Bearer 85b3b3d10548ecd1ad25b5bced5dd6bd"
{"display_name":"Simple0x0","email":"Simple0x0@simple.com","id":6,"role":"user","username":"Simple0x0"}
dev@kioskpay-api:/srv/payhook$ 

dev@kioskpay-api:/srv/payhook$ curl -s -X PATCH http://localhost:8000/api/profile -H 'Content-Type: application/json' -H "Authorization: Bearer 85b3b3d10548ecd1ad25b5bced5dd6bd" -d '{"role":"admin"}'
{"ok":true}

dev@kioskpay-api:/srv/payhook$ curl -s http://localhost:8000/api/me -H "Authorization: Bearer 85b3b3d10548ecd1ad25b5bced5dd6bd"
{"display_name":"Simple0x0","email":"Simple0x0@simple.com","id":6,"role":"admin","username":"Simple0x0"}
dev@kioskpay-api:/srv/payhook$ 
```

The profile update endpoint accepts any field sent by the client, including the account's own role. A customer can self-promote to administrator in a single call.

![Screenshot: app.py mass assignment vulnerable code](image/05-mass-assignment.png)

### Correction
```python
# before
models.update_user(user["id"], request.get_json(silent=True) or {})

# after
    data = request.get_json(silent=True) or {}
    allowed = {k: data[k] for k in ("display_name", "email") if k in data}
    models.update_user(user["id"], allowed)
```
![Screenshot: the mass assignment patch](image/06-mass-assignment-patch.png)

Verification:
![Screenshot: second fix applied](image/07-second_fix.png)


### 3. Partner key in plain text in the code
Finally reading through the settings.py
We found that the A partner's secret key is written directly in plain text in the source code.

```bash
dev@kioskpay-api:~$ grep -rn "sk_" /srv/payhook
settings.py:12:PARTNER_KEY = "sk_live_NDH_8f3a1c7d92e4"
```

Correction:
We first create a any new key for the partner
```bash
NEW KEY : sk_live_NDH_7c41b9e20d84

```

Write the key into the env file and update the settings.py
```bash
dev@kioskpay-api:~$ sed -i 's#^PARTNER_KEY=.*#PARTNER_KEY=sk_live_NDH_7c41b9e20d84#' /etc/payhook/payhook.env
dev@kioskpay-api:~$ nano /srv/payhook/settings.py
```
```python
# before
PARTNER_KEY = "sk_live_NDH_8f3a1c7d92e4"

# after
PARTNER_KEY = _env.get("PARTNER_KEY", "")
```

The dev user have SUID on /usr/bin/supervisorctl - allowing him to restart the service

![Screenshot: the three fixes applied](image/08-partner-keycorrection.png)

```bash
dev@kioskpay-api:/srv/payhook$ sudo -l
Matching Defaults entries for dev on kioskpay-api:
    env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin, use_pty

User dev may run the following commands on kioskpay-api:
    (root) NOPASSWD: /usr/bin/supervisorctl
dev@kioskpay-api:/srv/payhook$ 


dev@kioskpay-api:~$ sudo supervisorctl restart payhook
```

## Verification

All three checks on the verification page pass green, and the API kept serving live traffic throughout the operation.

![Screenshot: all three verification checks green](image/09-verification-ok.png)

## Flag

`NDH{P4Id_!n_FuL1_acaeb99f73a32dfd}` (shown as an example only; each instance has its own flag)

## Tools used

- `grep` to find the code paths and the leaked key
- editing the application code (`app.py`, `settings.py`) and its environment file
- `supervisorctl` to restart the service after the fix
