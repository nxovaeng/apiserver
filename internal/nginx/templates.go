package nginx

import "text/template"

type panelTmplData struct {
	Domain   string
	CertPath string
	KeyPath  string
	Port     string
}

// InternalHTTPAddr is the loopback address the Nginx http server listens on
// in stream-SNI mode. The stream server owns public 443; the http server
// only terminates TLS for panel / subscription / API / speedtest domains
// after the stream server forwards their SNI to this address.
const InternalHTTPAddr = "127.0.0.1:8443"

type streamRouteData struct {
	Domain   string
	Upstream string
}

type streamTmplData struct {
	Routes []streamRouteData
	// ManualLines are map entries outside the managed marker block,
	// preserved verbatim across regenerations (see stream_manual.go).
	ManualLines string
}

type subTmplData struct {
	Domain            string
	CertPath          string
	KeyPath           string
	SubPath           string
	ExposeAPI         bool
	Panel             bool
	PanelTarget       string
	SpeedtestSubPath  string
	SpeedtestFilePath string
}

const panelConfigTmplStr = `server {
    listen 80;
    listen [::]:80;
    server_name {{.Domain}};
    return 301 https://$host$request_uri;
}

server {
    listen 127.0.0.1:8443 ssl;
    http2 on;
    server_name {{.Domain}};

    ssl_certificate {{.CertPath}};
    ssl_certificate_key {{.KeyPath}};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-XSS-Protection "1; mode=block" always;

    location / {
        proxy_pass http://127.0.0.1:{{.Port}};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket support
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
`

// streamConfigTmplStr renders the L4 SNI passthrough file for stream_dir.
// It is included INSIDE a top-level `stream {}` block in nginx.conf:
//
//	stream {
//	    include /etc/nginx/stream.d/*.conf;
//	}
//
// so this file contains only the map + server, no outer `stream {}` wrapper.
// There is intentionally no `default` entry in the map: an unknown or empty
// SNI leaves $stream_upstream empty and the connection is closed
// (fail-closed) instead of landing on an xray inbound.
// proxy_timeout 2h matches the old HTTP timeouts; the stream default (10m)
// would kill idle XHTTP sessions.
const streamConfigTmplStr = `# Managed by Xray Panel: L4 SNI passthrough (stream mode).
# Node domains go straight to xray (TLS terminated by xray itself);
# panel / subscription / API / speedtest domains go to the internal
# Nginx http listener on 127.0.0.1:8443.
# Manual map entries OUTSIDE the managed marker block below are kept
# verbatim on regeneration; entries INSIDE the markers are generated
# from the panel, do not edit them. The server block is fully managed:
# for your own stream server, add a separate file in stream.d instead
# (the include glob picks it up).
map $ssl_preread_server_name $stream_upstream {
    hostnames;
{{.ManualLines}}    # BEGIN xray-panel managed routes
{{range .Routes}}    {{.Domain}} {{.Upstream}};
{{end}}    # END xray-panel managed routes
}

server {
    listen 443;
    listen [::]:443;
    ssl_preread on;
    proxy_pass $stream_upstream;
    proxy_connect_timeout 5s;
    proxy_timeout 2h;
    proxy_socket_keepalive on;
}
`

const subConfigTmplStr = `server {
    listen 80;
    listen [::]:80;
    server_name {{.Domain}};
    return 301 https://$host$request_uri;
}

server {
    listen 127.0.0.1:8443 ssl;
    http2 on;
    server_name {{.Domain}};

    ssl_certificate {{.CertPath}};
    ssl_certificate_key {{.KeyPath}};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 10m;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
{{if .ExposeAPI}}
    # Control-plane API reverse proxy (HTTPS / CDN compatible, SSE buffering disabled)
    location ^~ /api/v1/ {
        proxy_pass http://{{.PanelTarget}};
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 1h;
        client_max_body_size 32m;
    }
{{end}}{{if .SubPath}}
    # Public subscription endpoint proxy
    location ^~ {{.SubPath}}/ {
        proxy_pass http://{{.PanelTarget}};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
{{end}}{{if .SpeedtestFilePath}}
    # Speedtest origin 50MB file
    location = {{.SpeedtestSubPath}}/50mb.bin {
        alias {{.SpeedtestFilePath}};
        gzip off;
        add_header Cache-Control "no-store";
        add_header Access-Control-Allow-Origin "*";
    }
{{end}}{{if .Panel}}
    # Panel reverse proxy (fallback; endpoint locations win by longest prefix)
    location / {
        proxy_pass http://{{.PanelTarget}};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
{{else}}
    location / {
        return 404;
    }
{{end}}}
`

// streamManualOnlyTmplStr is the stream file in http front mode: the
// managed routes and the 443 stream server are removed (the http
// server owns 443), manual map entries outside the markers are kept
// verbatim so switching back to stream restores them. Without a
// stream server referencing $stream_upstream the map is inert.
const streamManualOnlyTmplStr = `# Managed by Xray Panel: stream routes disabled (http front mode).
# The http server owns 443 in http front mode, so the managed SNI
# routes and the stream 443 server are removed. Manual map entries
# OUTSIDE the managed marker block are kept verbatim and take effect
# again when switching back to stream mode.
map $ssl_preread_server_name $stream_upstream {
    hostnames;
{{.ManualLines}}    # BEGIN xray-panel managed routes
    # END xray-panel managed routes
}
`

var (
	panelConfigTmpl      = template.Must(template.New("panel").Parse(panelConfigTmplStr))
	streamConfigTmpl     = template.Must(template.New("stream").Parse(streamConfigTmplStr))
	streamManualOnlyTmpl = template.Must(template.New("stream-manual-only").Parse(streamManualOnlyTmplStr))
	subConfigTmpl        = template.Must(template.New("subscription").Parse(subConfigTmplStr))
)
