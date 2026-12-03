package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"esim-manager/internal/domain"
)

const selfSignedValidDays = 825

// EnsureSelfSignedCert reuses a valid existing ECDSA/TLS keypair (>7 days remaining)
// or generates a new ECDSA P-256 self-signed server certificate and 0600 PKCS#8 private key.
func EnsureSelfSignedCert(certPath, keyPath string, sanHosts []string) error {
	if strings.TrimSpace(certPath) == "" || strings.TrimSpace(keyPath) == "" {
		return domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "certPath and keyPath are required")
	}

	if validExistingCert(certPath, keyPath, 7*24*time.Hour) {
		return nil
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ECDSA P-256 key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("generate cert serial: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Esim-Manager WebUI",
			Organization: []string{"Esim-Manager"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(selfSignedValidDays * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	dnsSet := map[string]struct{}{"localhost": {}}
	ipSet := map[string]net.IP{
		"127.0.0.1": net.ParseIP("127.0.0.1"),
		"::1":       net.ParseIP("::1"),
	}
	for _, raw := range sanHosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			ipSet[ip.String()] = ip
		} else {
			dnsSet[h] = struct{}{}
		}
	}
	for d := range dnsSet {
		tmpl.DNSNames = append(tmpl.DNSNames, d)
	}
	for _, ip := range ipSet {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("create self-signed certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal PKCS8 private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

	if err := AtomicWriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := AtomicWriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

func validExistingCert(certPath, keyPath string, minRemaining time.Duration) bool {
	if _, err := os.Stat(certPath); err != nil {
		return false
	}
	if _, err := os.Stat(keyPath); err != nil {
		return false
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false
	}
	now := time.Now().UTC()
	if now.Before(leaf.NotBefore) {
		return false
	}
	return leaf.NotAfter.Sub(now) > minRemaining
}

// BuildTLSConfig prepares a *tls.Config when TLS is enabled, generating a self-signed cert if configured.
func BuildTLSConfig(cfg TLSConfig) (*tls.Config, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.AutoSelfSigned {
		if err := EnsureSelfSignedCert(cfg.CertFile, cfg.KeyFile, cfg.SANHosts); err != nil {
			return nil, err
		}
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, domain.WrapError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "failed to load TLS certificate/key", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}, nil
}
