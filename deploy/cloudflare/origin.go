package main

import (
	"bytes"
	"compress/gzip"
	"flag"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:17981", "回环监听地址")
	hostname := flag.String("hostname", "", "Cloudflare 公网主机名")
	web := flag.String("web", "", "生产 PWA 静态目录")
	backend := flag.String("backend", "http://127.0.0.1:17982", "本机 Axum 地址")
	proxySecretFile := flag.String("proxy-secret-file", "", "可选：反代至 Axum 的共享鉴权密钥文件")
	flag.Parse()

	proxySecret := strings.TrimSpace(os.Getenv("ZV_PROXY_SECRET"))
	if *proxySecretFile != "" {
		rawSecret, err := os.ReadFile(*proxySecretFile)
		if err != nil {
			log.Fatalf("读取 proxy-secret-file 失败: %v", err)
		}
		proxySecret = strings.TrimSpace(string(rawSecret))
	}
	if proxySecret != "" && len(proxySecret) < 32 {
		log.Fatal("反代共享密钥长度至少需要 32 字节")
	}
	target, err := url.ParseRequestURI(*backend)
	if err != nil || target.Scheme != "http" || target.Hostname() != "127.0.0.1" {
		log.Fatal("Axum 地址必须为回环 HTTP 地址")
	}
	loopback, _, err := net.SplitHostPort(*listen)
	if err != nil || loopback != "127.0.0.1" || *hostname == "" || *web == "" {
		log.Fatal("必须指定回环监听地址、Cloudflare 主机名和 PWA 目录")
	}
	if err := mime.AddExtensionType(".wasm", "application/wasm"); err != nil {
		log.Fatal(err)
	}

	proxy := &httputil.ReverseProxy{
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Cloudflare-CDN-Cache-Control", "no-store")
			http.Error(w, "同步后端暂时不可用", http.StatusBadGateway)
		},
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(target)
			request.Out.Host = request.In.Host
			// 先彻底清除访客可能携带的转发与内部代理头，仅信任 Cloudflare 注入的客户端 IP。
			request.Out.Header.Del("X-Forwarded-For")
			request.Out.Header.Del("X-ZV-Proxy-Secret")
			if ip := net.ParseIP(request.In.Header.Get("CF-Connecting-IP")); ip != nil {
				request.Out.Header.Set("X-Forwarded-For", ip.String())
			}
			if proxySecret != "" {
				request.Out.Header.Set("X-ZV-Proxy-Secret", proxySecret)
			}
		},
		ModifyResponse: func(response *http.Response) error {
			response.Header.Set("Cache-Control", "no-store")
			response.Header.Set("Cloudflare-CDN-Cache-Control", "no-store")
			return nil
		},
	}

	files := http.FileServer(http.Dir(*web))
	wasmFiles, err := filepath.Glob(filepath.Join(*web, "assets", "*.wasm"))
	if err != nil || len(wasmFiles) != 1 {
		log.Fatal("PWA 构建目录必须包含一个 WASM 文件")
	}
	wasmPath := "/assets/" + filepath.Base(wasmFiles[0])
	wasm, err := os.ReadFile(wasmFiles[0])
	if err != nil {
		log.Fatal(err)
	}
	var compressedWasm bytes.Buffer
	compressor := gzip.NewWriter(&compressedWasm)
	if _, err := compressor.Write(wasm); err != nil {
		log.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		log.Fatal(err)
	}
	const webCsp = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' https: wss:; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

	server := &http.Server{
		Addr:              *listen,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			isWebSocket := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
			if !isWebSocket {
				_ = rc.SetReadDeadline(time.Now().Add(30 * time.Second))
				_ = rc.SetWriteDeadline(time.Now().Add(60 * time.Second))
			}

			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Cloudflare-CDN-Cache-Control", "no-store")

			if !strings.EqualFold(r.Host, *hostname) {
				http.NotFound(w, r)
				return
			}
			// Cloudflare 设置访客协议。仅向 HTTPS 请求提供页面和认证接口。
			if r.Header.Get("X-Forwarded-Proto") != "https" {
				if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
					r.URL.Path != "/health" && !strings.HasPrefix(r.URL.Path, "/api/") {
					location := url.URL{Scheme: "https", Host: *hostname, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
					http.Redirect(w, r, location.String(), http.StatusPermanentRedirect)
					return
				}
				http.Error(w, "此接口要求 HTTPS", http.StatusForbidden)
				return
			}
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			if r.URL.Path == "/health" || strings.HasPrefix(r.URL.Path, "/api/") {
				// 保留访问令牌、原始 Origin 和 WebSocket 升级头。
				w.Header().Del("Cache-Control")
				w.Header().Del("Cloudflare-CDN-Cache-Control")
				w.Header().Del("X-Content-Type-Options")
				w.Header().Del("Referrer-Policy")
				w.Header().Del("X-Frame-Options")
				proxy.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Security-Policy", webCsp)
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/") && r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				// 构建资源的文件名包含内容哈希。
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				w.Header().Del("Cloudflare-CDN-Cache-Control")
			}
			if r.URL.Path == wasmPath {
				w.Header().Set("Vary", "Accept-Encoding")
				for _, encoding := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
					if strings.TrimSpace(encoding) == "gzip" {
						w.Header().Set("Content-Encoding", "gzip")
						w.Header().Set("Content-Type", "application/wasm")
						http.ServeContent(w, r, wasmPath, time.Time{}, bytes.NewReader(compressedWasm.Bytes()))
						return
					}
				}
			}
			if r.URL.Path == "/index.html" {
				r.URL.Path = "/"
			}
			files.ServeHTTP(w, r)
		}),
	}
	log.Fatal(server.ListenAndServe())
}
