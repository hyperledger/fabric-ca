/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package util_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/cfssl/config"
	"github.com/cloudflare/cfssl/csr"
	"github.com/cloudflare/cfssl/helpers"
	"github.com/cloudflare/cfssl/initca"
	"github.com/cloudflare/cfssl/signer"
	"github.com/cloudflare/cfssl/signer/local"
	. "github.com/hyperledger/fabric-ca/util"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	cspsigner "github.com/hyperledger/fabric-lib-go/bccsp/signer"
	"github.com/stretchr/testify/require"
)

func mldsaSigner(t *testing.T, opts bccsp.KeyGenOpts) crypto.Signer {
	t.Helper()
	k, err := csp.KeyGen(opts)
	require.NoError(t, err)
	s, err := cspsigner.New(csp, k)
	require.NoError(t, err)
	return s
}

// Go 1.27+ provides crypto/mldsa.
func TestMLDSAStdlibAvailable(t *testing.T) {
	out, err := exec.Command("go", "list", "crypto/mldsa").CombinedOutput()
	require.NoError(t, err, string(out))
}

// fabric-lib-go v1.1.6 BCCSP generates ML-DSA keys for all parameter sets.
func TestMLDSABCCSPKeyGen(t *testing.T) {
	for name, opts := range map[string]bccsp.KeyGenOpts{
		"44": &bccsp.MLDSA44KeyGenOpts{Temporary: true},
		"65": &bccsp.MLDSA65KeyGenOpts{Temporary: true},
		"87": &bccsp.MLDSA87KeyGenOpts{Temporary: true},
	} {
		t.Run(name, func(t *testing.T) {
			k, err := csp.KeyGen(opts)
			require.NoError(t, err)
			require.True(t, k.Private())
			msg := []byte("msg")
			sig, err := csp.Sign(k, msg, nil)
			require.NoError(t, err)
			ok, err := csp.Verify(k, sig, msg, nil)
			require.NoError(t, err)
			require.True(t, ok)
		})
	}
}

// fabric-ca maps the "mldsa" algorithm with sizes 44, 65 and 87 to ML-DSA keys.
func TestMLDSAKeyRequest(t *testing.T) {
	req := func(algo string, size int) *csr.CertificateRequest {
		return &csr.CertificateRequest{KeyRequest: &csr.KeyRequest{A: algo, S: size}}
	}
	for _, size := range []int{44, 65, 87} {
		k, s, err := BCCSPKeyRequestGenerate(req("mldsa", size), csp)
		require.NoError(t, err, size)
		require.True(t, k.Private())
		pub, ok := s.Public().(*mldsa.PublicKey)
		require.True(t, ok, "%T", s.Public())
		require.Len(t, pub.Bytes(), map[int]int{44: 1312, 65: 1952, 87: 2592}[size])
	}
	for _, tc := range []struct {
		algo string
		size int
	}{{"mldsa", 33}, {"mldsa", 256}, {"mldsa", 0}, {"ml-dsa", 65}, {"mldsa65", 65}, {"dilithium", 65}} {
		_, _, err := BCCSPKeyRequestGenerate(req(tc.algo, tc.size), csp)
		require.Errorf(t, err, "%s/%d", tc.algo, tc.size)
	}
	_, _, err := BCCSPKeyRequestGenerate(req("ecdsa", 256), csp)
	require.NoError(t, err)
}

// Go x509 creates an ML-DSA CSR and cfssl's parser accepts it.
func TestMLDSAX509CSRAccepted(t *testing.T) {
	s := mldsaSigner(t, &bccsp.MLDSA65KeyGenOpts{Temporary: true})
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, s)
	require.NoError(t, err)
	parsed, _, err := helpers.ParseCSR(der)
	require.NoError(t, err)
	require.Equal(t, x509.MLDSA, parsed.PublicKeyAlgorithm)
}

// Go x509 issues an ML-DSA certificate and the BCCSP imports its public key.
func TestMLDSAX509CertAndBCCSPImport(t *testing.T) {
	s := mldsaSigner(t, &bccsp.MLDSA65KeyGenOpts{Temporary: true})
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, s.Public(), s)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, x509.MLDSA65, cert.SignatureAlgorithm)
	require.NoError(t, cert.CheckSignatureFrom(cert))
	_, err = csp.KeyImport(cert, &bccsp.X509PublicKeyImportOpts{Temporary: true})
	require.NoError(t, err)
}

// cfssl v1.7.2 builds an ML-DSA CSR, initialises an ML-DSA CA, and the CA
// issues a certificate for an ML-DSA CSR.
func TestMLDSACFSSLSupported(t *testing.T) {
	caSigner := mldsaSigner(t, &bccsp.MLDSA65KeyGenOpts{Temporary: true})
	caPEM, _, err := initca.NewFromSigner(&csr.CertificateRequest{CN: "ca", CA: &csr.CAConfig{}}, caSigner)
	require.NoError(t, err)
	caCert, err := helpers.ParseCertificatePEM(caPEM)
	require.NoError(t, err)
	require.Equal(t, x509.MLDSA65, caCert.SignatureAlgorithm)

	clientSigner := mldsaSigner(t, &bccsp.MLDSA44KeyGenOpts{Temporary: true})
	csrPEM, err := csr.Generate(clientSigner, &csr.CertificateRequest{CN: "user"})
	require.NoError(t, err)

	s, err := local.NewSigner(caSigner, caCert, signer.DefaultSigAlgo(caSigner), &config.Signing{
		Default: &config.SigningProfile{Usage: []string{"cert sign"}, Expiry: time.Hour, ExpiryString: "1h"},
	})
	require.NoError(t, err)
	certPEM, err := s.Sign(signer.SignRequest{Request: string(csrPEM)})
	require.NoError(t, err)
	cert, err := helpers.ParseCertificatePEM(certPEM)
	require.NoError(t, err)
	require.Equal(t, x509.MLDSA, cert.PublicKeyAlgorithm)
	require.NoError(t, cert.CheckSignatureFrom(caCert))
}

// An ML-DSA PKCS#8 PEM key file imports into the BCCSP and signs.
func TestMLDSAImportKeyFromPEM(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))

	k, err := ImportBCCSPKeyFromPEM(file, csp, true)
	require.NoError(t, err)
	require.True(t, k.Private())
	sig, err := csp.Sign(k, []byte("msg"), nil)
	require.NoError(t, err)
	// The signature must verify under the original public key.
	require.NoError(t, mldsa.Verify(sk.PublicKey(), []byte("msg"), sig, nil))
}

// A token created with an ML-DSA key verifies, and a non-ECDSA/ML-DSA key is not silently accepted.
func TestMLDSAToken(t *testing.T) {
	k, err := csp.KeyGen(&bccsp.MLDSA44KeyGenOpts{Temporary: true})
	require.NoError(t, err)
	s, err := cspsigner.New(csp, k)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "u"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, s.Public(), s)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	token, err := CreateToken(csp, certPEM, k, "GET", "/x", []byte("body"))
	require.NoError(t, err)
	require.NotEmpty(t, token)
	_, err = VerifyToken(csp, token, "GET", "/x", []byte("body"), false)
	require.NoError(t, err)
	_, err = VerifyToken(csp, token, "GET", "/x", []byte("other"), false)
	require.Error(t, err)
}

// Token creation fails with an error, not an empty token, for a certificate with an unsupported key type.
func TestCreateTokenUnsupportedKeyType(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "u"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	k, err := csp.KeyGen(&bccsp.ECDSAP256KeyGenOpts{Temporary: true})
	require.NoError(t, err)
	token, err := CreateToken(csp, certPEM, k, "GET", "/x", nil)
	require.ErrorContains(t, err, "Unsupported public key type")
	require.Empty(t, token)
}
