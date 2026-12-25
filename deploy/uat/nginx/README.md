# nginx configs per server (UAT)

Live copies, compared with the servers on 2026-12-25. Current picture: [../CURRENT-STATE.md](../CURRENT-STATE.md).

| File | Goes to | State |
|---|---|---|
| `frontend-app-pos.conf` | frontend `/etc/nginx/conf.d/app-pos.conf` | live: POS pages, attack filtering, Frappe paths → middleware via t1 (`172.31.1.2:443`) |
| `frontend-app_proxy.inc` | frontend `/etc/nginx/app_proxy.inc` | live |
| `middleware-app-final.conf` | middleware `/etc/nginx/conf.d/app.conf` | live: default → dev1 (`/app`, `/desk` → 403 since 2026-12-24); `Host: chain.middleware.internal` → proxy via t2 |
| `middleware-sentinel-alerts.conf` | middleware `/etc/nginx/conf.d/sentinel-alerts.conf` | live: alert relay to the controller via t2 |
| `proxy-proxy.conf` | proxy `/etc/nginx/conf.d/proxy.conf` | live: t2 → PC via t3 |
| `pc-backend.conf` | PC `/etc/nginx/conf.d/backend.conf` | live: t3 → local Frappe site `app-erp` (no Frappe Cloud dev2 any more) |

The PC's Frappe files (`frappe-bench.conf`, the temporary public listener) are in `../frappe/nginx/`.

Routing today:
- **dev1** (Frappe Cloud): the middleware connects directly; the **default** for everything the frontend sends (the
  POS). The kill switch does not cut it. Its dashboard (`/app`, `/desk`) is blocked through the frontend.
- **dev2 = the PC** (site `app-erp`, on-prem since 2026-12-24): only through middleware → t2 → proxy → t3 → PC, selected
  with `Host: chain.middleware.internal`. The kill switch cuts it.
- Moving the POS to the PC = switch the middleware default to the chain (planned, with a fresh data restore first).
