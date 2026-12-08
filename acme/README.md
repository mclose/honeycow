# acme.sh + BIND nsupdate

This directory holds the per-deploy TSIG key used by the acme.sh sidecar
to satisfy the DNS-01 challenge against BIND.

## File layout

- `tsig.key` — the TSIG key, in BIND/nsupdate format. **Gitignored.** Place
  it here yourself; don't commit it. The acme container bind-mounts it
  read-only.

## TSIG key format

`tsig.key` should be a BIND keyfile, e.g.:

```
key "honeycow-acmesh-acme-202612" {
    algorithm hmac-sha512;
    secret "<base64 secret>";
};
```

acme.sh's `dns_nsupdate` hook reads this file directly and uses it with
`nsupdate -k`.

## BIND-side prep (do this on the master before issuing)

In the honeycow.net zone definition on the primary nameserver (`ns1.example.net`):

```
key "honeycow-acmesh-acme-202612" {
    algorithm hmac-sha512;
    secret "<base64 secret>";
};

zone "honeycow.net" {
    type primary;
    file "zones/db.honeycow.net";
    notify explicit;
    also-notify { /* ns2, ns3 */ };
    update-policy {
        grant honeycow-acmesh-acme-202612 name _acme-challenge.honeycow.net. TXT;
    };
};
```

The `update-policy` is scoped to the single label `_acme-challenge` and the
single record type `TXT`. The key can do nothing else.

Generate the key with:

```
tsig-keygen -a hmac-sha512 honeycow-acmesh-acme-202612
```

Put the resulting `key` block both in `named.conf` (master) and as the
content of `acme/tsig.key` on the honeycow VPS.

## Rotating the key

Key names follow `<host>-<consumer>-<purpose>-<yyyymm>`, one key per consumer
(crypto-inventory PLAN.md 1c, 2026-12-08). To rotate: add the new key and grant
on ns1 beside the old one, replace `acme/tsig.key` on the VPS (and the copy in
`claude:~/projects/honeycow/acme/tsig.key`), then recreate the sidecar:

```
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --force-recreate --no-deps acme
```

A restart is not enough. The file is a single-file bind mount, which pins the
old inode, so a replaced `tsig.key` stays invisible until the container is
recreated. Retire the old key only after ns1's update log shows the new one
in use. A staging test issue fails at CAA (honeycow.net pins the production
ACME account), but it still exercises the TSIG add and delete.
