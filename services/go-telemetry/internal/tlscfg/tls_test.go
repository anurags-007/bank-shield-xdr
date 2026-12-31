package tlscfg

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateTestCerts(t *testing.T, dir, prefix string) (caPath, certPath, keyPath string) {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: prefix + "-CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caPath = filepath.Join(dir, prefix+"-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, prefix+"-cert.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(dir, prefix+"-key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caPath, certPath, keyPath
}

func TestStrictTLSAndMutualTLSVerification(t *testing.T) {
	dir := t.TempDir()
	caPath, srvCert, srvKey := generateTestCerts(t, dir, "trusted")
	_, rogueCert, rogueKey := generateTestCerts(t, dir, "untrusted")

	srvCfg, err := LoadServerTLSConfig(srvCert, srvKey, caPath)
	if err != nil {
		t.Fatal(err)
	}
	if srvCfg.MinVersion != tls.VersionTLS12 || srvCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("expected TLS 1.2+ with strict client cert verification")
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = srvCfg
	srv.StartTLS()
	defer srv.Close()

	// Valid mTLS client succeeds
	cliOKCfg, err := LoadClientTLSConfig(caPath, srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	if cliOKCfg.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must remain false")
	}
	cliOK := &http.Client{Transport: &http.Transport{TLSClientConfig: cliOKCfg}}
	resp, err := cliOK.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected valid mTLS handshake, got error: %v", err)
	}
	_ = resp.Body.Close()

	// Untrusted client certificate must fail handshake
	cliRogueCfg, err := LoadClientTLSConfig(caPath, rogueCert, rogueKey)
	if err != nil {
		t.Fatal(err)
	}
	cliRogue := &http.Client{Transport: &http.Transport{TLSClientConfig: cliRogueCfg}}
	if _, err := cliRogue.Get(srv.URL); err == nil {
		t.Fatal("expected untrusted mTLS client certificate rejection")
	}
}
