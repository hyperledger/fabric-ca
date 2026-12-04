/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lib

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/cfssl/csr"
	"github.com/hyperledger/fabric-ca/api"
	"github.com/hyperledger/fabric-ca/lib/metadata"
	"github.com/hyperledger/fabric-ca/util"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/stretchr/testify/require"
)

// CAs and clients may use different algorithms. The certificate is signed with the CA key algorithm
// and carries the client key algorithm, at enrollment and at reenrollment.
func TestMLDSAEnrollment(t *testing.T) {
	type alg struct {
		kr  api.KeyRequest
		pub x509.PublicKeyAlgorithm
		sig x509.SignatureAlgorithm
	}
	mldsa65 := alg{api.KeyRequest{Algo: "mldsa", Size: 65}, x509.MLDSA, x509.MLDSA65}
	mldsa44 := alg{api.KeyRequest{Algo: "mldsa", Size: 44}, x509.MLDSA, x509.MLDSA44}
	ecdsa256 := alg{api.KeyRequest{Algo: "ecdsa", Size: 256}, x509.ECDSA, x509.ECDSAWithSHA256}
	for i, tc := range []struct {
		name       string
		ca, client alg
	}{
		{"mldsa CA, mldsa client", mldsa65, mldsa44},
		{"mldsa CA, ecdsa client", mldsa65, ecdsa256},
		{"ecdsa CA, mldsa client", ecdsa256, mldsa44},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := []int{7971, 7973, 7974}[i]
			home, clientHome := t.TempDir(), t.TempDir()
			srv := getServer(port, home, "", -1, t)
			require.NotNil(t, srv)
			srv.CA.Config.CSR.KeyRequest = &api.KeyRequest{Algo: tc.ca.kr.Algo, Size: tc.ca.kr.Size}
			require.NoError(t, srv.Start())
			defer func() { require.NoError(t, srv.Stop()) }()

			caCert, err := util.GetX509CertificateFromPEMFile(home + "/ca-cert.pem")
			require.NoError(t, err)
			require.Equal(t, tc.ca.pub, caCert.PublicKeyAlgorithm)

			c := &Client{Config: &ClientConfig{URL: fmt.Sprintf("http://localhost:%d", port)}, HomeDir: clientHome}
			kr := tc.client.kr
			csr := &api.CSRInfo{KeyRequest: &kr}
			resp, err := c.Enroll(&api.EnrollmentRequest{Name: "admin", Secret: "adminpw", CSR: csr})
			require.NoError(t, err)
			cert, err := util.GetX509CertificateFromPEM(resp.Identity.GetECert().Cert())
			require.NoError(t, err)
			require.Equal(t, tc.client.pub, cert.PublicKeyAlgorithm)
			require.Equal(t, tc.ca.sig, cert.SignatureAlgorithm)
			require.NoError(t, cert.CheckSignatureFrom(caCert))

			re, err := resp.Identity.Reenroll(&api.ReenrollmentRequest{CSR: csr})
			require.NoError(t, err)
			recert, err := util.GetX509CertificateFromPEM(re.Identity.GetECert().Cert())
			require.NoError(t, err)
			require.Equal(t, tc.client.pub, recert.PublicKeyAlgorithm)
			require.NoError(t, recert.CheckSignatureFrom(caCert))
		})
	}
}

// A server that is older than the database level (certificates level 2, version 1.5.23) refuses to start.
func TestOlderServerRefusesUpgradedDatabase(t *testing.T) {
	defer func(v string) { metadata.Version = v }(metadata.Version)
	const port = 7980
	home := t.TempDir()

	metadata.Version = "1.5.23"
	srv := getServer(port, home, "", -1, t)
	require.NotNil(t, srv)
	require.NoError(t, srv.Start())
	require.NoError(t, srv.Stop())

	metadata.Version = "1.5.22"
	old := &Server{
		Config:  &ServerConfig{Port: port, Debug: true},
		CA:      CA{Config: &CAConfig{}},
		HomeDir: home,
	}
	err := old.Start()
	if err == nil {
		_ = old.Stop()
	}
	require.ErrorContains(t, err, "newer than the server version")
}

func writeMLDSACA(t *testing.T, dir string, key *mldsa.PrivateKey) (certFile, keyFile string) {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mldsa-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certFile, keyFile = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certFile, keyFile
}

// validateMatchingKeys accepts a matching ML-DSA key and rejects another one.
func TestMLDSAValidateMatchingKeys(t *testing.T) {
	dir := t.TempDir()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	certFile, keyFile := writeMLDSACA(t, dir, key)
	cert, err := util.GetX509CertificateFromPEMFile(certFile)
	require.NoError(t, err)
	require.NoError(t, validateMatchingKeys(cert, keyFile))

	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	_, otherKeyFile := writeMLDSACA(t, t.TempDir(), other)
	require.ErrorContains(t, validateMatchingKeys(cert, otherKeyFile), "do not match")
}

// A CA configured with ML-DSA certificate and key files (key imported from PEM) enrolls identities.
func TestMLDSAEnrollmentWithCAKeyFiles(t *testing.T) {
	const port = 7972
	home := t.TempDir()
	clientHome := t.TempDir()
	srv := getServer(port, home, "", -1, t)
	require.NotNil(t, srv)

	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	srv.CA.Config.CA.Certfile, srv.CA.Config.CA.Keyfile = writeMLDSACA(t, t.TempDir(), key)
	require.NoError(t, srv.Start())
	defer func() { require.NoError(t, srv.Stop()) }()

	c := &Client{Config: &ClientConfig{URL: "http://localhost:7972"}, HomeDir: clientHome}
	resp, err := c.Enroll(&api.EnrollmentRequest{
		Name: "admin", Secret: "adminpw",
		CSR: &api.CSRInfo{KeyRequest: &api.KeyRequest{Algo: "mldsa", Size: 65}},
	})
	require.NoError(t, err)
	cert, err := util.GetX509CertificateFromPEM(resp.Identity.GetECert().Cert())
	require.NoError(t, err)
	require.Equal(t, x509.MLDSA87, cert.SignatureAlgorithm)
	require.Equal(t, x509.MLDSA, cert.PublicKeyAlgorithm)
}

// certinfo does not support ML-DSA keys. The decoder must still print the certificate.
func TestCertificateDecoderMLDSA(t *testing.T) {
	ca, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mldsa-user"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"user.example.com"}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, ca.Public(), ca)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	dir := t.TempDir()
	body, err := json.Marshal(map[string]string{"PEM": string(certPEM)})
	require.NoError(t, err)
	cd := NewCertificateDecoder(dir)
	require.NoError(t, cd.CertificateDecoder(json.NewDecoder(bytes.NewReader(body))))
	require.FileExists(t, filepath.Join(dir, "mldsa-user.pem"))

	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	out := certificateSummary(c)
	require.Contains(t, out, "mldsa-user")
	require.Contains(t, out, "ML-DSA")
	require.Contains(t, out, "user.example.com")
	require.Contains(t, out, "CA:false")
}

// The PKCS11 BCCSP cannot generate ML-DSA keys. The CA and the client must fail with a clear error.
func TestMLDSAKeyGenRejectedWithPKCS11(t *testing.T) {
	pkcs11 := &factory.FactoryOpts{Default: "PKCS11"}

	t.Run("client", func(t *testing.T) {
		c := &Client{Config: &ClientConfig{CSP: pkcs11}, csp: util.GetDefaultBCCSP()}
		cr := &csr.CertificateRequest{KeyRequest: &csr.KeyRequest{A: "mldsa", S: 65}}
		_, _, err := c.generateCSPSigner(cr, nil)
		require.ErrorContains(t, err, "PKCS11")
	})

	t.Run("root CA", func(t *testing.T) {
		ca := &CA{Config: &CAConfig{CSP: pkcs11}, csp: util.GetDefaultBCCSP(), HomeDir: t.TempDir()}
		ca.Config.CSR.KeyRequest = &api.KeyRequest{Algo: "mldsa", Size: 65}
		_, err := ca.getCACert()
		require.ErrorContains(t, err, "PKCS11")
	})
}

// Public key types other than RSA, ECDSA and ML-DSA are not checked, as before.
func TestValidateMatchingKeysOtherKeyTypes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ed"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))

	require.NoError(t, validateMatchingKeys(cert, keyFile))
}

// A certificate whose key certinfo does not support is an error, unless the key is ML-DSA.
func TestCertificateDecoderOtherKeyTypes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ed"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	require.NoError(t, err)
	body, err := json.Marshal(map[string]string{"PEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
	require.NoError(t, err)

	err = NewCertificateDecoder("").CertificateDecoder(json.NewDecoder(bytes.NewReader(body)))
	require.ErrorContains(t, err, "Unknown public key type")
}

// Every key generation goes through Client.GenCSR, including the enrollment of an intermediate CA.
func TestMLDSAGenCSRRejectedWithPKCS11(t *testing.T) {
	c := &Client{Config: &ClientConfig{CSP: &factory.FactoryOpts{Default: "PKCS11"}}, csp: util.GetDefaultBCCSP(), initialized: true}
	_, _, err := c.GenCSR(&api.CSRInfo{CN: "x", KeyRequest: &api.KeyRequest{Algo: "mldsa", Size: 65}}, "x")
	require.ErrorContains(t, err, "PKCS11")
}
