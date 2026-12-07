/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package lib

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	idemix "github.com/IBM/idemix/bccsp/schemes/dlog/crypto"
	math "github.com/IBM/mathlib"
	cfsslapi "github.com/cloudflare/cfssl/api"
	"github.com/cloudflare/cfssl/csr"
	"github.com/cloudflare/cfssl/log"
	"github.com/go-viper/mapstructure/v2"
	proto "github.com/golang/protobuf/proto"
	"github.com/hyperledger/fabric-ca/api"
	"github.com/hyperledger/fabric-ca/lib/client/credential"
	idemixcred "github.com/hyperledger/fabric-ca/lib/client/credential/idemix"
	x509cred "github.com/hyperledger/fabric-ca/lib/client/credential/x509"
	cidemix "github.com/hyperledger/fabric-ca/lib/common/idemix"
	sidemix "github.com/hyperledger/fabric-ca/lib/server/idemix"
	"github.com/hyperledger/fabric-ca/lib/streamer"
	"github.com/hyperledger/fabric-ca/lib/tls"
	"github.com/hyperledger/fabric-ca/util"
	"github.com/hyperledger/fabric-lib-go/bccsp"
	cspsigner "github.com/hyperledger/fabric-lib-go/bccsp/signer"
	"github.com/pkg/errors"
)

// Client is the fabric-ca client object
type Client struct {
	// The client's home directory
	HomeDir string `json:"homeDir,omitempty"`
	// The client's configuration
	Config *ClientConfig
	// Denotes if the client object is already initialized
	initialized bool
	// File and directory paths
	keyFile, certFile, idemixCredFile, idemixCredsDir, ipkFile, caCertsDir string
	// The crypto service provider (BCCSP)
	csp bccsp.BCCSP
	// HTTP client associated with this Fabric CA client
	httpClient *http.Client
	// Public key of Idemix issuer
	issuerPublicKey *idemix.IssuerPublicKey
	idemix          *idemix.Idemix
	curve           *math.Curve
	curveID         cidemix.CurveID
}

// GetCAInfoResponse is the response from the GetCAInfo call
type GetCAInfoResponse struct {
	// CAName is the name of the CA
	CAName string
	// CAChain is the PEM-encoded bytes of the fabric-ca-server's CA chain.
	// The 1st element of the chain is the root CA cert
	CAChain []byte
	// Idemix issuer public key of the CA
	IssuerPublicKey []byte
	// Idemix issuer revocation public key of the CA
	IssuerRevocationPublicKey []byte
	// Version of the server
	Version string
}

// EnrollmentResponse is the response from Client.Enroll and Identity.Reenroll
type EnrollmentResponse struct {
	Identity *Identity
	CAInfo   GetCAInfoResponse
}

// Init initializes the client
func (c *Client) Init() error {
	if !c.initialized {
		cfg := c.Config
		log.Debugf("Initializing client with config: %+v", cfg)
		if cfg.MSPDir == "" {
			cfg.MSPDir = "msp"
		}
		mspDir, err := util.MakeFileAbs(cfg.MSPDir, c.HomeDir)
		if err != nil {
			return err
		}
		cfg.MSPDir = mspDir
		// Key directory and file
		keyDir := mspKeystoreDir(mspDir)
		err = os.MkdirAll(keyDir, 0o700)
		if err != nil {
			return errors.Wrap(err, "Failed to create keystore directory")
		}
		if cfg.MySkFile != "" {
			// Use the custom key path when loading this identity for later commands (e.g. reenroll)
			c.keyFile, err = util.MakeFileAbsWithinDir(cfg.MySkFile, mspDir)
			if err != nil {
				return err
			}
		} else {
			c.keyFile = filepath.Join(keyDir, "key.pem")
		}

		// Cert directory and file
		certDir := path.Join(mspDir, "signcerts")
		err = os.MkdirAll(certDir, 0o755)
		if err != nil {
			return errors.Wrap(err, "Failed to create signcerts directory")
		}
		if cfg.MyCertFile != "" {
			certFile, err := util.MakeFileAbsWithinDir(cfg.MyCertFile, mspDir)
			if err != nil {
				return err
			}
			if err = os.MkdirAll(filepath.Dir(certFile), 0o755); err != nil {
				return errors.Wrap(err, "Failed to create directory for cert file")
			}
			c.certFile = certFile
		} else {
			c.certFile = path.Join(certDir, "cert.pem")
		}

		// CA certs directory
		c.caCertsDir = path.Join(mspDir, "cacerts")
		err = os.MkdirAll(c.caCertsDir, 0o755)
		if err != nil {
			return errors.Wrap(err, "Failed to create cacerts directory")
		}

		// CA's Idemix public key
		c.ipkFile = filepath.Join(mspDir, "IssuerPublicKey")

		// Idemix credentials directory
		c.idemixCredsDir = path.Join(mspDir, "user")
		err = os.MkdirAll(c.idemixCredsDir, 0o755)
		if err != nil {
			return errors.Wrap(err, "Failed to create Idemix credentials directory 'user'")
		}
		c.idemixCredFile = path.Join(c.idemixCredsDir, "SignerConfig")

		// Initialize BCCSP (the crypto layer)
		c.csp, err = util.InitBCCSP(&cfg.CSP, mspDir, c.HomeDir)
		if err != nil {
			return err
		}
		// Create http.Client object and associate it with this client
		err = c.initHTTPClient()
		if err != nil {
			return err
		}

		curveID, err := curveIDFromConfig(cfg.Idemix.Curve)
		if err != nil {
			return err
		}
		c.curveID = curveID
		c.curve = cidemix.CurveByID(curveID)
		c.idemix = cidemix.InstanceForCurve(curveID)

		// Successfully initialized the client
		c.initialized = true
	}
	return nil
}

func (c *Client) initHTTPClient() error {
	tr := new(http.Transport)
	if c.Config.TLS.Enabled {
		log.Info("TLS Enabled")

		err := tls.AbsTLSClient(&c.Config.TLS, c.HomeDir)
		if err != nil {
			return err
		}

		tlsConfig, err2 := tls.GetClientTLSConfig(&c.Config.TLS, c.csp)
		if err2 != nil {
			return fmt.Errorf("Failed to get client TLS config: %s", err2)
		}
		// set the default ciphers
		tlsConfig.CipherSuites = tls.DefaultCipherSuites
		tr.TLSClientConfig = tlsConfig
	}
	c.httpClient = &http.Client{Transport: tr}
	return nil
}

// GetCAInfo returns generic CA information
func (c *Client) GetCAInfo(req *api.GetCAInfoRequest) (*GetCAInfoResponse, error) {
	err := c.Init()
	if err != nil {
		return nil, err
	}
	body, err := util.Marshal(req, "GetCAInfo")
	if err != nil {
		return nil, err
	}
	cainforeq, err := c.newPost("cainfo", body)
	if err != nil {
		return nil, err
	}
	netSI := &api.CAInfoResponseNet{}
	err = c.SendReq(cainforeq, netSI)
	if err != nil {
		return nil, err
	}
	localSI := &GetCAInfoResponse{}
	err = c.net2LocalCAInfo(netSI, localSI)
	if err != nil {
		return nil, err
	}
	return localSI, nil
}

// GenCSR generates a CSR (Certificate Signing Request)
func (c *Client) GenCSR(req *api.CSRInfo, id string) ([]byte, bccsp.Key, error) {
	log.Debugf("GenCSR %+v", req)

	err := c.Init()
	if err != nil {
		return nil, nil, err
	}

	cr := c.newCertificateRequest(req, id)

	cspSigner, key, err := c.generateCSPSigner(cr, nil)
	if err != nil {
		return nil, nil, err
	}

	csrPEM, err := csr.Generate(cspSigner, cr)
	if err != nil {
		log.Debugf("failed generating CSR: %s", err)
		return nil, nil, err
	}

	return csrPEM, key, nil
}

// GenCSRUsingKey generates a CSR (Certificate Signing Request) using the
// supplied private key.
func (c *Client) GenCSRUsingKey(req *api.CSRInfo, id string, k bccsp.Key) ([]byte, bccsp.Key, error) {
	log.Debugf("GenCSRUsingKey %+v", req)

	err := c.Init()
	if err != nil {
		return nil, nil, err
	}

	cr := c.newCertificateRequest(req, id)

	cspSigner, key, err := c.generateCSPSigner(cr, k)
	if err != nil {
		return nil, nil, err
	}

	csrPEM, err := csr.Generate(cspSigner, cr)
	if err != nil {
		log.Debugf("failed generating CSR: %s", err)
		return nil, nil, err
	}

	return csrPEM, key, nil
}

// generateCSPSigner generates a crypto.Signer for a given certificate request.
// If a key is not provided, a new one will be generated.
func (c *Client) generateCSPSigner(cr *csr.CertificateRequest, key bccsp.Key) (crypto.Signer, bccsp.Key, error) {
	if key == nil {
		// generate new key
		if cr.KeyRequest != nil {
			if err := util.ValidateKeyAlgoForCSP(cr.KeyRequest.Algo(), c.Config.CSP); err != nil {
				return nil, nil, err
			}
		}
		key, cspSigner, err := util.BCCSPKeyRequestGenerate(cr, c.csp)
		if err != nil {
			log.Debugf("failed generating BCCSP key: %s", err)
			return nil, nil, err
		}
		return cspSigner, key, nil
	}

	// use existing key
	log.Debugf("generating signer with existing key: %s", hex.EncodeToString(key.SKI()))
	cspSigner, err := cspsigner.New(c.csp, key)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "Failed initializing CryptoSigner")
	}

	return cspSigner, key, nil
}

// Enroll enrolls a new identity
// @param req The enrollment request
func (c *Client) Enroll(req *api.EnrollmentRequest) (*EnrollmentResponse, error) {
	log.Debugf("Enrolling %+v", req)

	err := c.Init()
	if err != nil {
		return nil, err
	}

	if strings.ToLower(req.Type) == "idemix" {
		return c.handleIdemixEnroll(req)
	}
	return c.handleX509Enroll(req)
}

// Convert from network to local CA information
func (c *Client) net2LocalCAInfo(net *api.CAInfoResponseNet, local *GetCAInfoResponse) error {
	caChain, err := util.B64Decode(net.CAChain)
	if err != nil {
		return errors.WithMessage(err, "Failed to decode CA chain")
	}
	if net.IssuerPublicKey != "" {
		ipk, err := util.B64Decode(net.IssuerPublicKey)
		if err != nil {
			return errors.WithMessage(err, "Failed to decode issuer public key")
		}
		local.IssuerPublicKey = ipk
	}
	if net.IssuerRevocationPublicKey != "" {
		rpk, err := util.B64Decode(net.IssuerRevocationPublicKey)
		if err != nil {
			return errors.WithMessage(err, "Failed to decode issuer revocation key")
		}
		local.IssuerRevocationPublicKey = rpk
	}
	local.CAName = net.CAName
	local.CAChain = caChain
	local.Version = net.Version
	return nil
}

func mspKeystoreDir(mspDir string) string {
	return filepath.Join(mspDir, "keystore")
}

func bccspKeyFile(mspDir string, key bccsp.Key) string {
	return filepath.Join(mspKeystoreDir(mspDir), hex.EncodeToString(key.SKI())+"_sk")
}

// storeCustomKeyFile moves the BCCSP-managed private key to a custom path relative to the MSP
// directory, if MySkFile is configured.
func (c *Client) storeCustomKeyFile(key bccsp.Key) error {
	if c.Config.MySkFile == "" {
		return nil
	}
	src := bccspKeyFile(c.Config.MSPDir, key)
	dst, err := util.MakeFileAbsWithinDir(c.Config.MySkFile, c.Config.MSPDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return errors.Wrapf(err, "Failed to create directory for key file '%s'", dst)
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return errors.Wrapf(err, "Failed to read key file '%s'", src)
	}
	if err = util.WriteFile(dst, data, 0o600); err != nil {
		return err
	}
	return os.Remove(src)
}

func (c *Client) handleX509Enroll(req *api.EnrollmentRequest) (*EnrollmentResponse, error) {
	// Generate the CSR
	csrPEM, key, err := c.GenCSR(req.CSR, req.Name)
	if err != nil {
		return nil, errors.WithMessage(err, "Failure generating CSR")
	}
	if err := c.storeCustomKeyFile(key); err != nil {
		return nil, err
	}

	reqNet := &api.EnrollmentRequestNet{
		CAName:   req.CAName,
		AttrReqs: req.AttrReqs,
	}

	if req.CSR != nil {
		reqNet.SignRequest.Hosts = req.CSR.Hosts
	}
	reqNet.SignRequest.Request = string(csrPEM)
	reqNet.SignRequest.Profile = req.Profile
	reqNet.SignRequest.Label = req.Label

	body, err := util.Marshal(reqNet, "SignRequest")
	if err != nil {
		return nil, err
	}

	// Send the CSR to the fabric-ca server with basic auth header
	post, err := c.newPost("enroll", body)
	if err != nil {
		return nil, err
	}
	post.SetBasicAuth(req.Name, req.Secret)
	var result api.EnrollmentResponseNet
	err = c.SendReq(post, &result)
	if err != nil {
		return nil, err
	}

	// Create the enrollment response
	return c.newEnrollmentResponse(&result, req.Name, key)
}

// Handles enrollment request for an Idemix credential
//  1. Sends a request with empty body to the /api/v1/idemix/credentail REST endpoint
//     of the server to get a Nonce from the CA
//  2. Constructs a credential request using the nonce, CA's idemix public key
//  3. Sends a request with the CredentialRequest object in the body to the
//     /api/v1/idemix/credentail REST endpoint to get a credential
func (c *Client) handleIdemixEnroll(req *api.EnrollmentRequest) (*EnrollmentResponse, error) {
	log.Debugf("Getting nonce from CA %s", req.CAName)
	reqNet := &api.IdemixEnrollmentRequestNet{
		CAName: req.CAName,
	}
	var identity *Identity

	// Get nonce from the CA
	body, err := util.Marshal(reqNet, "NonceRequest")
	if err != nil {
		return nil, errors.WithMessage(err, "Failed to marshal nonce request")
	}
	post, err := c.newPost("idemix/credential", body)
	if err != nil {
		return nil, errors.WithMessage(err, "Failed to create HTTP request for getting a nonce")
	}
	err = c.addAuthHeaderForIdemixEnroll(req, identity, body, post)
	if err != nil {
		return nil, errors.WithMessage(err,
			"Either username/password or X509 enrollment certificate is required to request an Idemix credential")
	}

	// Send the request and process the response
	var result api.IdemixEnrollmentResponseNet
	err = c.SendReq(post, &result)
	if err != nil {
		return nil, err
	}
	nonceBytes, err := util.B64Decode(result.Nonce)
	if err != nil {
		return nil, errors.WithMessage(err,
			fmt.Sprintf("Failed to decode nonce that was returned by CA %s", req.CAName))
	}

	nonce := c.curve.NewZrFromBytes(nonceBytes)
	log.Infof("Successfully got nonce from CA %s", req.CAName)

	ipkBytes, err := util.B64Decode(result.CAInfo.IssuerPublicKey)
	if err != nil {
		return nil, errors.WithMessage(err, fmt.Sprintf("Failed to decode issuer public key that was returned by CA %s", req.CAName))
	}
	// Create credential request
	credReq, sk, err := c.newIdemixCredentialRequest(nonce, ipkBytes)
	if err != nil {
		return nil, errors.WithMessage(err, "Failed to create an Idemix credential request")
	}
	reqNet.CredRequest = credReq
	log.Info("Successfully created an Idemix credential request")

	body, err = util.Marshal(reqNet, "CredentialRequest")
	if err != nil {
		return nil, errors.WithMessage(err, "Failed to marshal Idemix credential request")
	}

	// Send the cred request to the CA
	post, err = c.newPost("idemix/credential", body)
	if err != nil {
		return nil, errors.WithMessage(err, "Failed to create HTTP request for getting Idemix credential")
	}
	err = c.addAuthHeaderForIdemixEnroll(req, identity, body, post)
	if err != nil {
		return nil, errors.WithMessage(err,
			"Either username/password or X509 enrollment certificate is required to request idemix credential")
	}
	err = c.SendReq(post, &result)
	if err != nil {
		return nil, err
	}
	log.Infof("Successfully received Idemix credential from CA %s", req.CAName)
	return c.newIdemixEnrollmentResponse(identity, &result, sk, req.Name)
}

// addAuthHeaderForIdemixEnroll adds authenticate header to the specified HTTP request
// It adds basic authentication header if userName and password are specified in the
// specified EnrollmentRequest object. Else, checks if a X509 credential in the client's
// MSP directory, if so, loads the identity, creates an oauth token based on the loaded
// identity's X509 credential, and adds the token to the HTTP request. The loaded
// identity is passed back to the caller.
func (c *Client) addAuthHeaderForIdemixEnroll(req *api.EnrollmentRequest, id *Identity,
	body []byte, post *http.Request,
) error {
	if req.Name != "" && req.Secret != "" {
		post.SetBasicAuth(req.Name, req.Secret)
		return nil
	}
	if id == nil {
		err := c.checkX509Enrollment()
		if err != nil {
			return err
		}
		id, err = c.LoadMyIdentity()
		if err != nil {
			return err
		}
	}
	err := id.addTokenAuthHdr(post, body)
	if err != nil {
		return err
	}
	return nil
}

// newEnrollmentResponse creates a client enrollment response from a network response
// @param result The result from server
// @param id Name of identity being enrolled or reenrolled
// @param key The private key which was used to sign the request
func (c *Client) newEnrollmentResponse(result *api.EnrollmentResponseNet, id string, key bccsp.Key) (*EnrollmentResponse, error) {
	log.Debugf("newEnrollmentResponse %s", id)
	certByte, err := util.B64Decode(result.Cert)
	if err != nil {
		return nil, errors.WithMessage(err, "Invalid response format from server")
	}
	signer, err := x509cred.NewSigner(key, certByte)
	if err != nil {
		return nil, err
	}
	x509Cred := x509cred.NewCredential(c.certFile, c.keyFile, c)
	err = x509Cred.SetVal(signer)
	if err != nil {
		return nil, err
	}
	resp := &EnrollmentResponse{
		Identity: NewIdentity(c, id, []credential.Credential{x509Cred}),
	}
	err = c.net2LocalCAInfo(&result.ServerInfo, &resp.CAInfo)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// newIdemixEnrollmentResponse creates a client idemix enrollment response from a network response
func (c *Client) newIdemixEnrollmentResponse(identity *Identity, result *api.IdemixEnrollmentResponseNet,
	sk *math.Zr, id string,
) (*EnrollmentResponse, error) {
	log.Debugf("newIdemixEnrollmentResponse %s", id)
	credBytes, err := util.B64Decode(result.Credential)
	if err != nil {
		return nil, errors.WithMessage(err, "Invalid response format from server")
	}

	criBytes, err := util.B64Decode(result.CRI)
	if err != nil {
		return nil, errors.WithMessage(err, "Invalid response format from server")
	}

	// Create SignerConfig object with credential bytes from the response
	// and secret key
	role, _ := result.Attrs["Role"].(int)
	ou, _ := result.Attrs["OU"].(string)
	enrollmentID, _ := result.Attrs["EnrollmentID"].(string)
	revocationHandle := result.Attrs[sidemix.AttrRevocationHandle].(string)
	signerConfig := &idemixcred.SignerConfig{
		CurveID:                         cidemix.Curves.ByID(c.curveID),
		Cred:                            credBytes,
		Sk:                              sk.Bytes(),
		Role:                            role,
		OrganizationalUnitIdentifier:    ou,
		EnrollmentID:                    enrollmentID,
		CredentialRevocationInformation: criBytes,
		RevocationHandle:                revocationHandle,
	}

	// Create IdemixCredential object
	cred := idemixcred.NewCredential(c.idemixCredFile, c, c.curveID)
	err = cred.SetVal(signerConfig)
	if err != nil {
		return nil, err
	}
	if identity == nil {
		identity = NewIdentity(c, id, []credential.Credential{cred})
	} else {
		identity.creds = append(identity.creds, cred)
	}

	resp := &EnrollmentResponse{
		Identity: identity,
	}
	err = c.net2LocalCAInfo(&result.CAInfo, &resp.CAInfo)
	if err != nil {
		return nil, err
	}
	log.Infof("Successfully processed response from the CA")
	return resp, nil
}

// newCertificateRequest creates a certificate request which is used to generate
// a CSR (Certificate Signing Request)
func (c *Client) newCertificateRequest(req *api.CSRInfo, id string) *csr.CertificateRequest {
	cr := &csr.CertificateRequest{CN: id}

	if req != nil {
		cr.Names = req.Names
		cr.Hosts = req.Hosts
		cr.CA = req.CA
		cr.SerialNumber = req.SerialNumber

		keyRequest := req.KeyRequest
		if keyRequest == nil || (keyRequest.Size == 0 && keyRequest.Algo == "") {
			keyRequest = api.NewKeyRequest()
		}
		cr.KeyRequest = newCfsslKeyRequest(keyRequest)

		return cr
	}

	// Default requested hosts are local hostname
	hostname, _ := os.Hostname()
	if hostname != "" {
		cr.Hosts = []string{hostname}
	}

	cr.KeyRequest = newCfsslKeyRequest(api.NewKeyRequest())

	return cr
}

// newIdemixCredentialRequest returns CredentialRequest object, a secret key, and a random number used in
// the creation of credential request.
func (c *Client) newIdemixCredentialRequest(nonce *math.Zr, ipkBytes []byte) (*idemix.CredRequest, *math.Zr, error) {
	rand, err := c.curve.Rand()
	if err != nil {
		return nil, nil, errors.Errorf("failed obtaining randomness source: %v", err)
	}
	sk := c.curve.NewRandomZr(rand)

	issuerPubKey, err := c.getIssuerPubKey(ipkBytes)
	if err != nil {
		return nil, nil, err
	}
	credReq, err := c.idemix.NewCredRequest(sk, nonce.Bytes(), issuerPubKey, rand, c.idemix.Translator)
	return credReq, sk, err
}

func (c *Client) getIssuerPubKey(ipkBytes []byte) (*idemix.IssuerPublicKey, error) {
	var err error
	if len(ipkBytes) == 0 {
		ipkBytes, err = os.ReadFile(c.ipkFile)
		if err != nil {
			return nil, errors.Wrapf(err, "Error reading CA's Idemix public key at '%s'", c.ipkFile)
		}
	}
	pubKey := &idemix.IssuerPublicKey{}
	err = proto.Unmarshal(ipkBytes, pubKey)
	if err != nil {
		return nil, err
	}
	c.issuerPublicKey = pubKey
	return c.issuerPublicKey, nil
}

// LoadMyIdentity loads the client's identity from disk
func (c *Client) LoadMyIdentity() (*Identity, error) {
	log.Debugf("LoadMyIdentity ")
	err := c.Init()
	if err != nil {
		return nil, err
	}
	return c.LoadIdentity(c.keyFile, c.certFile, c.idemixCredFile)
}

// LoadIdentity loads an identity from disk
func (c *Client) LoadIdentity(keyFile, certFile, idemixCredFile string) (*Identity, error) {
	log.Debugf("Loading identity: keyFile=%s, certFile=%s", keyFile, certFile)
	err := c.Init()
	if err != nil {
		return nil, err
	}

	var creds []credential.Credential
	var x509Found, idemixFound bool
	x509Cred := x509cred.NewCredential(certFile, keyFile, c)
	err = x509Cred.Load()
	if err == nil {
		x509Found = true
		creds = append(creds, x509Cred)
	} else {
		log.Debugf("No X509 credential found at %s, %s", keyFile, certFile)
	}

	idemixCred := idemixcred.NewCredential(idemixCredFile, c, c.curveID)
	err = idemixCred.Load()
	if err == nil {
		idemixFound = true
		creds = append(creds, idemixCred)
	} else {
		log.Debugf("No Idemix credential found at %s", idemixCredFile)
	}

	if !x509Found && !idemixFound {
		return nil, errors.New("Identity does not posses any enrollment credentials")
	}

	return c.NewIdentity(creds)
}

// NewIdentity creates a new identity
func (c *Client) NewIdentity(creds []credential.Credential) (*Identity, error) {
	if len(creds) == 0 {
		return nil, errors.New("No credentials specified. Atleast one credential must be specified")
	}
	name, err := creds[0].EnrollmentID()
	if err != nil {
		return nil, err
	}
	if len(creds) == 1 {
		return NewIdentity(c, name, creds), nil
	}

	// TODO: Get the enrollment ID from the creds...they all should return same value
	// for i := 1; i < len(creds); i++ {
	// 	localid, err := creds[i].EnrollmentID()
	// 	if err != nil {
	// 		return nil, err
	// 	}
	// 	if localid != name {
	// 		return nil, errors.New("Specified credentials belong to different identities, they should be long to same identity")
	// 	}
	// }
	return NewIdentity(c, name, creds), nil
}

// NewX509Identity creates a new identity
func (c *Client) NewX509Identity(name string, creds []credential.Credential) x509cred.Identity {
	return NewIdentity(c, name, creds)
}

// LoadCSRInfo reads CSR (Certificate Signing Request) from a file
// @parameter path The path to the file contains CSR info in JSON format
func (c *Client) LoadCSRInfo(path string) (*api.CSRInfo, error) {
	csrJSON, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var csrInfo api.CSRInfo
	err = util.Unmarshal(csrJSON, &csrInfo, "LoadCSRInfo")
	if err != nil {
		return nil, err
	}
	return &csrInfo, nil
}

// GetCertFilePath returns the path to the certificate file for this client
func (c *Client) GetCertFilePath() string {
	return c.certFile
}

// GetCSP returns BCCSP instance associated with this client
func (c *Client) GetCSP() bccsp.BCCSP {
	return c.csp
}

// GetIssuerPubKey returns issuer public key associated with this client
func (c *Client) GetIssuerPubKey() (*idemix.IssuerPublicKey, error) {
	if c.issuerPublicKey == nil {
		return c.getIssuerPubKey(nil)
	}
	return c.issuerPublicKey, nil
}

// newGet create a new GET request
func (c *Client) newGet(endpoint string) (*http.Request, error) {
	curl, err := c.getURL(endpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("GET", curl, bytes.NewReader([]byte{}))
	if err != nil {
		return nil, errors.Wrapf(err, "Failed creating GET request for %s", curl)
	}
	return req, nil
}

// newPut create a new PUT request
func (c *Client) newPut(endpoint string, reqBody []byte) (*http.Request, error) {
	curl, err := c.getURL(endpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("PUT", curl, bytes.NewReader(reqBody))
	if err != nil {
		return nil, errors.Wrapf(err, "Failed creating PUT request for %s", curl)
	}
	return req, nil
}

// newDelete create a new DELETE request
func (c *Client) newDelete(endpoint string) (*http.Request, error) {
	curl, err := c.getURL(endpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("DELETE", curl, bytes.NewReader([]byte{}))
	if err != nil {
		return nil, errors.Wrapf(err, "Failed creating DELETE request for %s", curl)
	}
	return req, nil
}

// NewPost create a new post request
func (c *Client) newPost(endpoint string, reqBody []byte) (*http.Request, error) {
	curl, err := c.getURL(endpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", curl, bytes.NewReader(reqBody))
	if err != nil {
		return nil, errors.Wrapf(err, "Failed posting to %s", curl)
	}
	return req, nil
}

// SendReq sends a request to the fabric-ca-server and fills in the result
func (c *Client) SendReq(req *http.Request, result interface{}) (err error) {
	reqStr := util.HTTPRequestToString(req)
	log.Debugf("Sending request\n%s", reqStr)

	err = c.Init()
	if err != nil {
		return err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return errors.Wrapf(err, "%s failure of request: %s", req.Method, reqStr)
	}
	var respBody []byte
	if resp.Body != nil {
		respBody, err = io.ReadAll(resp.Body)
		defer func() {
			err := resp.Body.Close()
			if err != nil {
				log.Debugf("Failed to close the response body: %s", err.Error())
			}
		}()
		if err != nil {
			return errors.Wrapf(err, "Failed to read response of request: %s", reqStr)
		}
		log.Debugf("Received response\n%s", util.HTTPResponseToString(resp))
	}
	var body *cfsslapi.Response
	if len(respBody) > 0 {
		body = new(cfsslapi.Response)
		err = json.Unmarshal(respBody, body)
		if err != nil {
			return errors.Wrapf(err, "Failed to parse response: %s", respBody)
		}
		if len(body.Errors) > 0 {
			var errorMsg string
			for _, err := range body.Errors {
				msg := fmt.Sprintf("Response from server: Error Code: %d - %s\n", err.Code, err.Message)
				if errorMsg == "" {
					errorMsg = msg
				} else {
					errorMsg = errorMsg + fmt.Sprintf("\n%s", msg)
				}
			}
			return errors.New(errorMsg)
		}
	}
	scode := resp.StatusCode
	if scode >= 400 {
		return errors.Errorf("Failed with server status code %d for request:\n%s", scode, reqStr)
	}
	if body == nil {
		return errors.Errorf("Empty response body:\n%s", reqStr)
	}
	if !body.Success {
		return errors.Errorf("Server returned failure for request:\n%s", reqStr)
	}
	log.Debugf("Response body result: %+v", body.Result)
	if result != nil {
		return mapstructure.Decode(body.Result, result)
	}
	return nil
}

// StreamResponse reads the response as it comes back from the server
func (c *Client) StreamResponse(req *http.Request, stream string, cb func(*json.Decoder) error) (err error) {
	reqStr := util.HTTPRequestToString(req)
	log.Debugf("Sending request\n%s", reqStr)

	err = c.Init()
	if err != nil {
		return err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return errors.Wrapf(err, "%s failure of request: %s", req.Method, reqStr)
	}
	defer resp.Body.Close()

	dec := json.NewDecoder(resp.Body)
	results, err := streamer.StreamJSONArray(dec, stream, cb)
	if err != nil {
		return err
	}
	if !results {
		fmt.Println("No results returned")
	}
	return nil
}

func (c *Client) getURL(endpoint string) (string, error) {
	nurl, err := NormalizeURL(c.Config.URL)
	if err != nil {
		return "", err
	}
	rtn := fmt.Sprintf("%s/%s", nurl, endpoint)
	return rtn, nil
}

// CheckEnrollment returns an error if this client is not enrolled
func (c *Client) CheckEnrollment() error {
	err := c.Init()
	if err != nil {
		return err
	}
	var x509Enrollment, idemixEnrollment bool
	err = c.checkX509Enrollment()
	if err == nil {
		x509Enrollment = true
	}
	err2 := c.checkIdemixEnrollment()
	if err2 == nil {
		idemixEnrollment = true
	}
	if x509Enrollment || idemixEnrollment {
		return nil
	}
	log.Errorf("Enrollment check failed: either because '%s' or  '%s'", err.Error(), err2.Error())
	return errors.New("Enrollment information does not exist. Please execute enroll command first. Example: fabric-ca-client enroll -u http://user:userpw@serverAddr:serverPort")
}

func (c *Client) checkX509Enrollment() error {
	keyFileExists := util.FileExists(c.keyFile)
	certFileExists := util.FileExists(c.certFile)
	if keyFileExists && certFileExists {
		return nil
	}
	// If key file does not exist, but certFile does, key file is probably
	// stored by bccsp, so check to see if this is the case
	if certFileExists {
		_, _, _, err := util.GetSignerFromCertFile(c.certFile, c.csp)
		if err == nil {
			// Yes, the key is stored by BCCSP
			return nil
		}
	}
	return fmt.Errorf("x509 enrollment information does not exist - certFile: %s keyFile: %s", c.certFile, c.keyFile)
}

// checkIdemixEnrollment returns an error if CA's Idemix public key and user's
// Idemix credential does not exist and if they exist and credential verification
// fails. Returns nil if the credential verification succeeds
func (c *Client) checkIdemixEnrollment() error {
	log.Debugf("CheckIdemixEnrollment - ipkFile: %s, idemixCredFile: %s", c.ipkFile, c.idemixCredFile)

	idemixIssuerPubKeyExists := util.FileExists(c.ipkFile)
	idemixCredExists := util.FileExists(c.idemixCredFile)
	if idemixIssuerPubKeyExists && idemixCredExists {
		err := c.verifyIdemixCredential()
		if err != nil {
			return errors.WithMessage(err, "Idemix enrollment check failed")
		}
		return nil
	}
	return errors.New("Idemix enrollment information does not exist")
}

func (c *Client) verifyIdemixCredential() error {
	ipk, err := c.getIssuerPubKey(nil)
	if err != nil {
		return err
	}
	credfileBytes, err := util.ReadFile(c.idemixCredFile)
	if err != nil {
		return errors.Wrapf(err, "Failed to read %s", c.idemixCredFile)
	}
	signerConfig := &idemixcred.SignerConfig{}
	err = json.Unmarshal(credfileBytes, signerConfig)
	if err != nil {
		return errors.Wrapf(err, "Failed to unmarshal signer config from %s", c.idemixCredFile)
	}

	cred := new(idemix.Credential)
	err = proto.Unmarshal(signerConfig.GetCred(), cred)
	if err != nil {
		return errors.Wrap(err, "Failed to unmarshal Idemix credential from signer config")
	}
	sk := c.curve.NewZrFromBytes(signerConfig.GetSk())

	// Verify that the credential is cryptographically valid
	err = cred.Ver(sk, ipk, c.curve, c.idemix.Translator)
	if err != nil {
		return errors.Wrap(err, "Idemix credential is not cryptographically valid")
	}
	return nil
}

func newCfsslKeyRequest(bkr *api.KeyRequest) *csr.KeyRequest {
	return &csr.KeyRequest{A: bkr.Algo, S: bkr.Size}
}

// NormalizeURL normalizes a full or partial URL to a full URL, using
// configuration for missing elements.
func NormalizeURL(addr string) (*url.URL, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = util.GetServerURL()
	}

	u, err := url.Parse(addr)
	if err != nil {
		return nil, err
	}

	if u.Opaque != "" {
		port, path, found := strings.Cut(u.Opaque, "/")
		if found {
			u = u.JoinPath(path)
		}
		u.Host = net.JoinHostPort(u.Scheme, port)
		u.Scheme = ""
		u.Opaque = ""
	} else if u.Host == "" {
		u.Host = net.JoinHostPort(u.Path, util.GetServerPort())
		u.Path = ""
	} else if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Host, util.GetServerPort())
	}

	if u.Scheme == "" {
		u.Scheme = "http"
	} else if !isValidScheme(u.Scheme) {
		return nil, errors.Errorf("invalid scheme: %s", u.Scheme)
	}

	// Parse again to ensure URL contains no invalid characters
	return url.Parse(u.String())
}

func isValidScheme(scheme string) bool {
	return scheme == "http" || scheme == "https"
}
