/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package util_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	. "github.com/hyperledger/fabric-ca/util"
	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/stretchr/testify/require"
)

// mldsaPKCS8 returns a PKCS#8 ML-DSA-65 key whose private key field starts with innerTag.
// Go writes tag 0x80 (seed only). OpenSSL writes 0x30 (seed and expanded key) by default.
func mldsaPKCS8(t *testing.T, innerTag byte) []byte {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	if innerTag == 0x80 {
		return der
	}
	var p struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	_, err = asn1.Unmarshal(der, &p)
	require.NoError(t, err)
	p.PrivateKey = append([]byte{innerTag}, make([]byte, 64)...)
	out, err := asn1.Marshal(p)
	require.NoError(t, err)
	return out
}

func TestDERToPrivateKeyMLDSA(t *testing.T) {
	key, err := DERToPrivateKey(mldsaPKCS8(t, 0x80))
	require.NoError(t, err)
	require.IsType(t, &mldsa.PrivateKey{}, key)

	// An ML-DSA key with a seed and an expanded key, as written by OpenSSL, is not supported.
	// The error must tell the user how to convert the key.
	_, err = DERToPrivateKey(mldsaPKCS8(t, 0x30))
	require.ErrorContains(t, err, "seed-only")

	_, err = DERToPrivateKey(mldsaPKCS8(t, 0x04))
	require.ErrorContains(t, err, "semi-expanded")

	// Other invalid input keeps the generic error.
	_, err = DERToPrivateKey([]byte("not a key"))
	require.ErrorContains(t, err, "Invalid key type")
}

func TestPEMAndImportMLDSAKeyWithExpandedKey(t *testing.T) {
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mldsaPKCS8(t, 0x30)})

	_, err := PEMtoPrivateKey(keyPEM, nil)
	require.ErrorContains(t, err, "seed-only")

	keyFile := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	_, err = ImportBCCSPKeyFromPEM(keyFile, csp, true)
	require.ErrorContains(t, err, "seed-only")
}

func TestValidateKeyAlgoForCSP(t *testing.T) {
	pkcs11 := &factory.FactoryOpts{Default: "PKCS11"}
	sw := &factory.FactoryOpts{Default: "SW"}

	// The PKCS#11 provider cannot generate ML-DSA keys; it falls back to a read-only software keystore.
	err := ValidateKeyAlgoForCSP("mldsa", pkcs11)
	require.ErrorContains(t, err, "PKCS11")
	require.ErrorContains(t, err, "SW")
	require.Error(t, ValidateKeyAlgoForCSP("MLDSA", &factory.FactoryOpts{Default: "pkcs11"}))

	require.NoError(t, ValidateKeyAlgoForCSP("mldsa", sw))
	require.NoError(t, ValidateKeyAlgoForCSP("mldsa", nil))
	require.NoError(t, ValidateKeyAlgoForCSP("ecdsa", pkcs11))
	require.NoError(t, ValidateKeyAlgoForCSP("", pkcs11))
}

// An Ed25519 CA key cannot be loaded by Fabric CA, with or without a key match check.
func TestDERToPrivateKeyRejectsEd25519(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	_, err = DERToPrivateKey(der)
	require.ErrorContains(t, err, "unknown private key type")
}
