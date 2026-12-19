# Frontend: /etc/nginx/app_proxy.inc  (unchanged by t1: it only names the upstream from app-pos.conf)
proxy_pass http://app_middleware;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto http;
proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $connection_upgrade;
proxy_read_timeout 120s;
proxy_connect_timeout 30s;
