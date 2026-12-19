# nginx configs per server (UAT)

| File | Goes to | State |
|---|---|---|
| `frontend-app-pos.conf` | frontend `/etc/nginx/conf.d/app-pos.conf` | after t1: upstream `172.31.1.2:443` (tunnel) |
| `frontend-app_proxy.inc` | frontend `/etc/nginx/app_proxy.inc` | unchanged |
| `middleware-app.conf` | middleware `/etc/nginx/conf.d/app.conf` | transition: tunnel endpoints + legacy public port 80 |
| `middleware-app-final.conf` | middleware `/etc/nginx/conf.d/app.conf` | final: tunnel only, port 80 gone |
| `pc-backend.conf` | PC `/etc/nginx/conf.d/backend.conf` | dev2 version: apply only when the dev1/dev2 split is decided (today the PC serves dev1) |

The proxy's `/etc/nginx/conf.d/proxy.conf` is in `UAT-SETUP.md` section 8 (unchanged: it passes everything to the PC).

Routing (decided 2026-12-18):
- **dev1** (`app-dev1.example.com`): the middleware connects directly. It's the **default** for everything the
  frontend sends. The kill switch does not cut it.
- **dev2** (`app-dev2.example.com`): only through the chain, middleware → t2 → proxy → t3 → PC → dev2, using the
  PC's `pc-backend.conf`. The middleware selects it when the request carries `Host: chain.middleware.internal`.
  The kill switch cuts it.
- How the POS calls dev2 is still open (developer).

Apply order: the middleware first (dev1 direct becomes the default, so the frontend keeps seeing dev1), **then**
the PC's `pc-backend.conf` (the chain switches to dev2). The other way round, the frontend would see dev2 data
for a while.
