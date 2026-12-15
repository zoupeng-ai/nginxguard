/**
 * NginxGuard — Production Hardened nginx.conf Snippet Generator & Built-In Presets
 * Pure ESM, zero runtime dependencies, zero Node-only imports (runs identically in Node 20+ & browsers).
 */

export function generateHardenedSnippet() {
  return `# Hardened Production Reverse-Proxy nginx.conf (Zero NGX001-NGX018 Findings)
http {
    server_tokens off;
    gzip on;
    gzip_types text/plain text/css application/json application/javascript;

    # Rate limiting & Slowloris DoS protection
    limit_req_zone $binary_remote_addr zone=api_limit:10m rate=20r/s;
    client_max_body_size 10m;
    client_body_timeout 12s;
    client_header_timeout 12s;

    # Port 80 -> Strict HTTPS 301 Redirect
    server {
        listen 80;
        server_name app.example.com;
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl http2;
        server_name app.example.com;
        root /var/www/app/public;

        # Modern TLS 1.2 / 1.3 only
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
        ssl_prefer_server_ciphers on;

        # Security headers (repeat via shared include in any child location that calls add_header!)
        add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;
        add_header X-Frame-Options "DENY" always;

        # Block hidden dotfiles (.git, .env, .htaccess) except /.well-known
        location ~ /\\.(?!well-known) {
            deny all;
        }

        # Safe static alias (trailing slash matches both location & alias)
        location /static/ {
            alias /var/www/app/static/;
        }

        # Hardened Reverse Proxy
        location /api/ {
            limit_req zone=api_limit burst=40 nodelay;
            proxy_pass http://127.0.0.1:8080;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_hide_header X-Powered-By;
        }

        # Internal-only metrics endpoint
        location = /nginx_status {
            stub_status;
            allow 127.0.0.1;
            deny all;
        }
    }
}`;
}

export const PRESETS = Object.freeze({
  offBySlashHeaderWipeout: {
    labelEn: 'Off-by-Slash + Header Wipeout + CRLF Vulnerable Config',
    labelZh: 'Off-by-Slash 穿越 + Header 继承清空 + CRLF 注入高危配置',
    content: `http {
    server_tokens on;
    merge_slashes off;

    server {
        listen 443 ssl;
        server_name portal.example.com;
        ssl_protocols TLSv1.2 TLSv1.3;

        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;

        # NGX001: Off-by-Slash alias traversal (/static../.env!)
        location /static {
            alias /var/www/portal/static/;
        }

        # NGX002: Child add_header silently wipes parent HSTS/nosniff/Referrer-Policy!
        location /assets/ {
            add_header Cache-Control "public, max-age=86400";
        }

        # NGX003: Decoded $uri in return enables CRLF response splitting
        location /old/ {
            return 302 https://portal.example.com$uri;
        }

        # NGX012: Reflected CORS origin with credentials=true
        location /cors-api/ {
            add_header Access-Control-Allow-Origin $http_origin;
            add_header Access-Control-Allow-Credentials true;
            proxy_pass http://127.0.0.1:4000;
        }
    }
}
`,
  },

  openProxyWeakTls: {
    labelEn: 'Open Proxy SSRF + Weak TLS + Exposed .git',
    labelZh: 'Open Proxy SSRF + 弱 TLS + 暴露 .git 与目录列表',
    content: `http {
    server {
        listen 443 ssl;
        server_name legacy.example.com;
        root /etc;

        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
        ssl_ciphers HIGH:RC4:MD5:!aNULL;
        autoindex on;

        location /fetch {
            proxy_pass http://$arg_target;
        }

        location /status {
            stub_status;
        }
    }
}
`,
  },

  plaintextUnboundedDos: {
    labelEn: 'Plaintext HTTP + Unbounded DoS + Missing Hardening',
    labelZh: '明文 HTTP 80 暴露 + 无界请求体 DoS 风险',
    content: `http {
    client_max_body_size 0;

    server {
        listen 80;
        server_name shop.example.com;
        root /var/www/shop;

        location / {
            root /var/www/shop/alt;
            proxy_pass http://127.0.0.1:3000;
        }
    }
}
`,
  },

  hardenedReverseProxy: {
    labelEn: 'Hardened Production Reverse Proxy (Grade A+)',
    labelZh: '生产级加固反向代理配置（Grade A+，零风险）',
    content: generateHardenedSnippet(),
  },
});
