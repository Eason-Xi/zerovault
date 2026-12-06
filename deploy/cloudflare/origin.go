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
	flag.Parse()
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
			// 只使用 Cloudflare 注入的客户端 IP，不继承访客提供的转发链。
			if ip := net.ParseIP(request.In.Header.Get("CF-Connecting-IP")); ip != nil {
				request.Out.Header.Set("X-Forwarded-For", ip.String())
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
	server := &http.Server{
		Addr:              *listen,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			w.Header().Set("Strict-Transport-Security", "max-age=86400")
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
