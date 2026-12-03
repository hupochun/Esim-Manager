package android

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	DefaultCustomCertDirs = []string{
		"/data/adb/esim_manager/certs",
	}
	DefaultSystemCertDirs = []string{
		"/apex/com.android.conscrypt/cacerts",
		"/system/etc/security/cacerts",
		"/data/misc/keychain/certs-added",
	}
)

// TrustPoolOptions configures certificate directories and extra PEMs loaded into an x509.CertPool.
type TrustPoolOptions struct {
	CustomDirs         []string
	SystemDirs         []string
	ExtraPEMs          [][]byte
	IncludeHostSystem  bool
	IncludeEmbeddedCAs bool
}

// TrustPoolReport summarizes certificates loaded across sources.
type TrustPoolReport struct {
	Pool             *x509.CertPool
	LoadedFiles      int
	LoadedCerts      int
	EmbeddedLoaded   int
	ExtraLoaded      int
	SkippedSymlinks  int
	UnreadableFiles  int
}

// DefaultTrustPoolOptions returns the standard Android + custom eSIM CA search paths.
func DefaultTrustPoolOptions() TrustPoolOptions {
	return TrustPoolOptions{
		CustomDirs:         append([]string(nil), DefaultCustomCertDirs...),
		SystemDirs:         append([]string(nil), DefaultSystemCertDirs...),
		IncludeHostSystem:  true,
		IncludeEmbeddedCAs: true,
	}
}

// LoadTrustPool loads Android Conscrypt/system CAs, custom CAs, and optional extra PEMs into a CertPool.
func LoadTrustPool(opts TrustPoolOptions) (*x509.CertPool, error) {
	rep, err := LoadTrustPoolWithReport(opts)
	if err != nil {
		return nil, err
	}
	return rep.Pool, nil
}

// LoadTrustPoolWithReport loads certificates and returns loading diagnostics.
func LoadTrustPoolWithReport(opts TrustPoolOptions) (*TrustPoolReport, error) {
	var pool *x509.CertPool
	if opts.IncludeHostSystem {
		if sysPool, err := x509.SystemCertPool(); err == nil && sysPool != nil {
			pool = sysPool
		}
	}
	if pool == nil {
		pool = x509.NewCertPool()
	}

	report := &TrustPoolReport{Pool: pool}

	dirs := make([]string, 0, len(opts.CustomDirs)+len(opts.SystemDirs))
	dirs = append(dirs, opts.CustomDirs...)
	dirs = append(dirs, opts.SystemDirs...)

	for _, dir := range dirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			fullPath := filepath.Join(dir, entry.Name())
			if isSameDirSymlink(dir, fullPath) {
				report.SkippedSymlinks++
				continue
			}
			info, err := os.Stat(fullPath)
			if err != nil || info.IsDir() {
				continue
			}
			data, err := os.ReadFile(fullPath)
			if err != nil {
				report.UnreadableFiles++
				continue
			}
			n := loadCertBytes(pool, data)
			if n > 0 {
				report.LoadedFiles++
				report.LoadedCerts += n
			}
		}
	}

	for _, raw := range opts.ExtraPEMs {
		n := loadCertBytes(pool, raw)
		report.ExtraLoaded += n
		report.LoadedCerts += n
	}

	if opts.IncludeEmbeddedCAs {
		for _, ca := range EmbeddedGSMACICerts() {
			if len(ca.PEM) == 0 {
				continue
			}
			n := loadCertBytes(pool, ca.PEM)
			report.EmbeddedLoaded += n
			report.LoadedCerts += n
		}
	}

	return report, nil
}

func isSameDirSymlink(dir, fullPath string) bool {
	linfo, err := os.Lstat(fullPath)
	if err != nil || (linfo.Mode()&os.ModeSymlink) == 0 {
		return false
	}
	target, err := os.Readlink(fullPath)
	if err != nil {
		return false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(dir, target)
	}
	cleanDir := filepath.Clean(dir)
	cleanTargetDir := filepath.Clean(filepath.Dir(target))
	return cleanDir == cleanTargetDir
}

// loadCertBytes parses CERTIFICATE PEM blocks, OpenSSL TRUSTED CERTIFICATE (X509_AUX) PEM blocks,
// and raw DER certificates, adding each parsed X.509 certificate to pool.
func loadCertBytes(pool *x509.CertPool, data []byte) int {
	if pool == nil || len(data) == 0 {
		return 0
	}
	added := 0
	foundPEM := false
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		foundPEM = true
		switch block.Type {
		case "CERTIFICATE":
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				pool.AddCert(cert)
				added++
			}
		case "TRUSTED CERTIFICATE":
			// OpenSSL X509_AUX appends a CERT_AUX ASN.1 sequence after the X.509 Certificate SEQUENCE.
			// asn1.Unmarshal into RawValue extracts only the first ASN.1 SEQUENCE (FullBytes).
			var raw asn1.RawValue
			if _, err := asn1.Unmarshal(block.Bytes, &raw); err == nil && len(raw.FullBytes) > 0 {
				if cert, err := x509.ParseCertificate(raw.FullBytes); err == nil {
					pool.AddCert(cert)
					added++
				}
			}
		}
	}
	if !foundPEM {
		if cert, err := x509.ParseCertificate(data); err == nil {
			pool.AddCert(cert)
			added++
		}
	}
	return added
}

// NewHTTPClient creates an *http.Client wired with Android DNS resolution and Android/GSMA trust CAs.
func NewHTTPClient(resolver *AndroidResolver, opts TrustPoolOptions, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	pool, err := LoadTrustPool(opts)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		DialContext:           NewAndroidDialContext(resolver),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}, nil
}
