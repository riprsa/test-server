package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

type config struct {
	TLSMode       string
	Domain        string
	Email         string
	ACMECacheDir  string
	ACMEHTTPAddr  string
	HTTP09Addr    string
	HTTPAddr      string
	HTTPSAddr     string
	HTTP3Addr     string
	CertFile      string
	KeyFile       string
}

func main() {
	cfg := loadConfig()
	handler := routes()

	go startHTTP09(cfg.HTTP09Addr)
	go startHTTP(cfg.HTTPAddr, handler)

	switch cfg.TLSMode {
	case "acme":
		startTLSWithACME(cfg, handler)
	default:
		if err := os.MkdirAll(filepath.Dir(cfg.CertFile), 0o755); err != nil {
			log.Fatal(err)
		}
		if err := ensureCert(cfg.CertFile, cfg.KeyFile); err != nil {
			log.Fatal(err)
		}
		go startHTTPSWithFiles(cfg.HTTPSAddr, cfg.CertFile, cfg.KeyFile, handler)
		go startHTTP3WithFiles(cfg.HTTP3Addr, cfg.CertFile, cfg.KeyFile, handler)
	}

	log.Printf("test-server running")
	log.Printf("tls_mode: %s", cfg.TLSMode)
	log.Printf("http09: %s", cfg.HTTP09Addr)
	log.Printf("http/h1+h2c: %s", cfg.HTTPAddr)
	if cfg.TLSMode == "acme" {
		log.Printf("https/h1+h2: %s (acme domain=%s)", cfg.HTTPSAddr, cfg.Domain)
		log.Printf("http3: %s (acme domain=%s)", cfg.HTTP3Addr, cfg.Domain)
		log.Printf("acme http challenge addr: %s", cfg.ACMEHTTPAddr)
	} else {
		log.Printf("https/h1+h2: %s", cfg.HTTPSAddr)
		log.Printf("http3: %s", cfg.HTTP3Addr)
	}
	select {}
}

func loadConfig() config {
	return config{
		TLSMode:      strings.ToLower(env("TS_TLS_MODE", "self-signed")),
		Domain:       env("TS_DOMAIN", ""),
		Email:        env("TS_EMAIL", ""),
		ACMECacheDir: env("TS_ACME_CACHE_DIR", "./certs/acme-cache"),
		ACMEHTTPAddr: env("TS_ACME_HTTP_ADDR", ":80"),
		HTTP09Addr:   env("TS_HTTP09_ADDR", ":8081"),
		HTTPAddr:     env("TS_HTTP_ADDR", ":8080"),
		HTTPSAddr:    env("TS_HTTPS_ADDR", ":8443"),
		HTTP3Addr:    env("TS_HTTP3_ADDR", ":8444"),
		CertFile:     env("TS_CERT_FILE", "./certs/server-cert.pem"),
		KeyFile:      env("TS_KEY_FILE", "./certs/server-key.pem"),
	}
}

func env(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok\nproto=%s\nmethod=%s\nhost=%s\ntls=%t\n", r.Proto, r.Method, r.Host, r.TLS != nil)
	})
	m.HandleFunc("/http1", func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 {
			http.Error(w, "requires http/1.x", http.StatusHTTPVersionNotSupported)
			return
		}
		fmt.Fprintf(w, "http1 ok: %s\n", r.Proto)
	})
	m.HandleFunc("/http2", func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "requires http/2", http.StatusHTTPVersionNotSupported)
			return
		}
		fmt.Fprintf(w, "http2 ok: %s\n", r.Proto)
	})
	m.HandleFunc("/http3", func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 {
			http.Error(w, "requires http/3", http.StatusHTTPVersionNotSupported)
			return
		}
		fmt.Fprintf(w, "http3 ok: %s\n", r.Proto)
	})
	m.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-proto", r.Proto)
		_, _ = w.Write([]byte("echo\n"))
	})
	m.HandleFunc("/ws", wsHandler)
	return m
}

var upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

func wsHandler(w http.ResponseWriter, r *http.Request) {
	c, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer c.Close()
	for {
		mt, msg, err := c.ReadMessage()
		if err != nil {
			return
		}
		if err := c.WriteMessage(mt, []byte("ws:"+string(msg))); err != nil {
			return
		}
	}
}

func startHTTP(addr string, h http.Handler) {
	s := &http.Server{Addr: addr, Handler: h2c.NewHandler(h, &http2.Server{})}
	log.Fatal(s.ListenAndServe())
}

func startHTTPSWithFiles(addr, certFile, keyFile string, h http.Handler) {
	s := &http.Server{Addr: addr, Handler: h}
	log.Fatal(s.ListenAndServeTLS(certFile, keyFile))
}

func startHTTP3WithFiles(addr, certFile, keyFile string, h http.Handler) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	s := &http3.Server{Addr: addr, Handler: h, TLSConfig: tlsCfg}
	log.Fatal(s.ListenAndServeTLS(certFile, keyFile))
}

func startTLSWithACME(cfg config, h http.Handler) {
	if cfg.Domain == "" {
		log.Fatal("TS_DOMAIN is required when TS_TLS_MODE=acme")
	}
	if err := os.MkdirAll(cfg.ACMECacheDir, 0o755); err != nil {
		log.Fatal(err)
	}

	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cfg.ACMECacheDir),
		HostPolicy: autocert.HostWhitelist(cfg.Domain),
		Email:      cfg.Email,
	}

	go func() {
		challenge := manager.HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			target := "https://" + cfg.Domain + r.URL.RequestURI()
			http.Redirect(w, r, target, http.StatusMovedPermanently)
		}))
		log.Fatal(http.ListenAndServe(cfg.ACMEHTTPAddr, challenge))
	}()

	tlsCfg := manager.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12
	tlsCfg.NextProtos = []string{"h2", "http/1.1", "h3", acmeALPNProto}

	httpsSrv := &http.Server{Addr: cfg.HTTPSAddr, Handler: h, TLSConfig: tlsCfg}
	go func() { log.Fatal(httpsSrv.ListenAndServeTLS("", "")) }()

	h3Srv := &http3.Server{Addr: cfg.HTTP3Addr, Handler: h, TLSConfig: tlsCfg}
	go func() { log.Fatal(h3Srv.ListenAndServe()) }()
}

const acmeALPNProto = "acme-tls/1"

func startHTTP09(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleHTTP09(conn)
	}
}

func handleHTTP09(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return
	}
	if strings.HasPrefix(strings.TrimSpace(string(buf[:n])), "GET ") {
		_, _ = conn.Write([]byte("<html><body>http/0.9-ish ok</body></html>\n"))
	}
}

var certOnce sync.Once

func ensureCert(certFile, keyFile string) error {
	if _, err := os.Stat(certFile); err == nil {
		if _, err := os.Stat(keyFile); err == nil {
			return nil
		}
	}
	var retErr error
	certOnce.Do(func() { retErr = genSelfSigned(certFile, keyFile) })
	return retErr
}

func genSelfSigned(certFile, keyFile string) error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "test-server.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "test-server.local"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	certOut, err := os.Create(certFile)
	if err != nil {
		return err
	}
	defer certOut.Close()
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		return err
	}
	keyOut, err := os.Create(keyFile)
	if err != nil {
		return err
	}
	defer keyOut.Close()
	return pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
}
