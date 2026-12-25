# Used by public-temp.conf (TEMPORARY). Frappe picks the site by Host, so Host is always app-erp;
# redirects that name app-erp are rewritten back to the address the user typed.
proxy_pass http://127.0.0.1:80;
proxy_set_header Host app-erp;
proxy_set_header X-Frappe-Site-Name app-erp;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto http;
proxy_redirect http://app-erp/ /;
proxy_redirect http://app-erp:80/ /;
proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $connection_upgrade;
proxy_read_timeout 120s;
proxy_connect_timeout 30s;
