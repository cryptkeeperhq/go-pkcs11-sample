// Command go-pkcs11-sample demonstrates using CryptKeeper keys from Go
// through the pkcs11-cryptkeeper PKCS#11 module (libckpkcs11).
//
// It initializes the module, logs in, lists every key on the token, then
// runs a live sign/verify with the first RSA, EC, and ML-DSA private keys
// it finds, and an encrypt/decrypt round trip with the first AES key.
//
// The module is configured by pkcs11.json (host, port, client certificate).
// This program points CK_PKCS11_CONFIG at the pkcs11.json in the
// cryptkeeperhq root before initializing, so it works out of the box:
//
//	go mod tidy
//	go run .
//
// Any PIN works. Identity is the client certificate in pkcs11.json, not
// the PIN; that is the CryptKeeper model and the module documents it.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/miekg/pkcs11"
)

const (
	// Vendor-defined ML-DSA key type and mechanism.
	// See the pkcs11-cryptkeeper README: CKM_CK_ML_DSA = 0x80000104.
	ckkMLDSA = 0x80000104
	ckmMLDSA = 0x80000104

	pin = "0000" // ceremonial: the client certificate is the identity
)

var keyTypeNames = map[uint64]string{
	pkcs11.CKK_RSA: "RSA",
	pkcs11.CKK_EC:  "EC",
	pkcs11.CKK_AES: "AES",
	ckkMLDSA:        "ML-DSA (vendor)",
}

var classNames = map[uint64]string{
	pkcs11.CKO_PUBLIC_KEY:  "public key",
	pkcs11.CKO_PRIVATE_KEY: "private key",
	pkcs11.CKO_SECRET_KEY:  "secret key",
	pkcs11.CKO_CERTIFICATE: "certificate",
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func attrUint(attrs []*pkcs11.Attribute, typ uint) (uint64, bool) {
	for _, a := range attrs {
		if a.Type == typ && len(a.Value) > 0 {
			b := make([]byte, 8)
			copy(b, a.Value)
			return binary.LittleEndian.Uint64(b), true
		}
	}
	return 0, false
}

func attrString(attrs []*pkcs11.Attribute, typ uint) string {
	for _, a := range attrs {
		if a.Type == typ {
			return string(a.Value)
		}
	}
	return ""
}

// findObjects returns every object matching the template.
func findObjects(p *pkcs11.Ctx, sh pkcs11.SessionHandle, template []*pkcs11.Attribute) ([]pkcs11.ObjectHandle, error) {
	if err := p.FindObjectsInit(sh, template); err != nil {
		return nil, err
	}
	defer p.FindObjectsFinal(sh)
	var out []pkcs11.ObjectHandle
	for {
		objs, _, err := p.FindObjects(sh, 32)
		if err != nil {
			return nil, err
		}
		if len(objs) == 0 {
			return out, nil
		}
		out = append(out, objs...)
	}
}

type keyInfo struct {
	handle  pkcs11.ObjectHandle
	label   string
	class   uint64
	keyType uint64
}

func describe(p *pkcs11.Ctx, sh pkcs11.SessionHandle, oh pkcs11.ObjectHandle) (keyInfo, error) {
	attrs, err := p.GetAttributeValue(sh, oh, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil),
	})
	if err != nil {
		return keyInfo{}, err
	}
	ki := keyInfo{handle: oh, label: attrString(attrs, pkcs11.CKA_LABEL)}
	ki.class, _ = attrUint(attrs, pkcs11.CKA_CLASS)
	ki.keyType, _ = attrUint(attrs, pkcs11.CKA_KEY_TYPE)
	return ki, nil
}

func signAndVerify(p *pkcs11.Ctx, sh pkcs11.SessionHandle, ki keyInfo, mech uint, data []byte) {
	m := []*pkcs11.Mechanism{pkcs11.NewMechanism(mech, nil)}
	if err := p.SignInit(sh, m, ki.handle); err != nil {
		fmt.Printf("    sign init failed: %v\n", err)
		return
	}
	sig, err := p.Sign(sh, data)
	if err != nil {
		fmt.Printf("    sign failed: %v\n", err)
		return
	}
	fmt.Printf("    signed %d bytes -> %d-byte signature\n", len(data), len(sig))
	if err := p.VerifyInit(sh, m, ki.handle); err != nil {
		fmt.Printf("    verify init failed: %v\n", err)
		return
	}
	if err := p.Verify(sh, data, sig); err != nil {
		fmt.Printf("    VERIFY FAILED: %v\n", err)
		return
	}
	fmt.Println("    verified OK")
}

func aesRoundTrip(p *pkcs11.Ctx, sh pkcs11.SessionHandle, ki keyInfo) {
	iv := make([]byte, 16)
	if _, err := rand.Read(iv); err != nil {
		fatal("reading randomness: %v", err)
	}
	m := []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_AES_CBC_PAD, iv)}
	plaintext := []byte("attack at dawn: the eagle has landed")
	if err := p.EncryptInit(sh, m, ki.handle); err != nil {
		fmt.Printf("    encrypt init failed: %v\n", err)
		return
	}
	ct, err := p.Encrypt(sh, plaintext)
	if err != nil {
		fmt.Printf("    encrypt failed: %v\n", err)
		return
	}
	fmt.Printf("    encrypted %d bytes -> %d bytes (CBC, PKCS#7 padded)\n", len(plaintext), len(ct))
	if err := p.DecryptInit(sh, m, ki.handle); err != nil {
		fmt.Printf("    decrypt init failed: %v\n", err)
		return
	}
	pt, err := p.Decrypt(sh, ct)
	if err != nil {
		fmt.Printf("    decrypt failed: %v\n", err)
		return
	}
	fmt.Printf("    decrypted back to: %q\n", string(pt))
}

func main() {
	modulePath := flag.String("module", filepath.Join("..", "pkcs11-cryptkeeper", "target", "release", "libckpkcs11.dylib"),
		"path to libckpkcs11")
	configPath := flag.String("config", filepath.Join("..", "pkcs11.json"),
		"path to pkcs11.json (the module's config: host, port, client cert)")
	flag.Parse()

	absConfig, err := filepath.Abs(*configPath)
	if err != nil {
		fatal("resolving config path: %v", err)
	}
	if _, err := os.Stat(absConfig); err != nil {
		fatal("config not found at %s", absConfig)
	}
	// The module reads its config from CK_PKCS11_CONFIG at C_Initialize.
	os.Setenv("CK_PKCS11_CONFIG", absConfig)

	p := pkcs11.New(*modulePath)
	if p == nil {
		fatal("could not load module %s (build it first: cargo build --release in pkcs11-cryptkeeper)", *modulePath)
	}
	defer p.Destroy()
	if err := p.Initialize(); err != nil {
		fatal("C_Initialize: %v", err)
	}
	defer p.Finalize()
	fmt.Println("module initialized")

	slots, err := p.GetSlotList(true)
	if err != nil || len(slots) == 0 {
		fatal("GetSlotList: %v", err)
	}
	slot := slots[0]
	if info, err := p.GetTokenInfo(slot); err == nil {
		fmt.Printf("token: %s (serial %s)\n", info.Label, info.SerialNumber)
	}

	sh, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION)
	if err != nil {
		fatal("OpenSession: %v", err)
	}
	defer p.CloseSession(sh)
	if err := p.Login(sh, pkcs11.CKU_USER, pin); err != nil {
		fatal("Login: %v", err)
	}
	defer p.Logout(sh)
	fmt.Println("logged in (any PIN works; identity is the client certificate)")

	handles, err := findObjects(p, sh, []*pkcs11.Attribute{})
	if err != nil {
		fatal("FindObjects: %v", err)
	}
	fmt.Printf("\n%d objects on the token:\n", len(handles))
	var keys []keyInfo
	for _, h := range handles {
		ki, err := describe(p, sh, h)
		if err != nil {
			fmt.Printf("  handle %d: could not read attributes: %v\n", h, err)
			continue
		}
		keys = append(keys, ki)
		fmt.Printf("  %-28s %-12s %s\n", ki.label, classNames[ki.class], keyTypeNames[ki.keyType])
	}

	data := []byte("CryptKeeper PKCS#11 sample: sign me")
	for _, ki := range keys {
		if ki.class != pkcs11.CKO_PRIVATE_KEY {
			continue
		}
		switch ki.keyType {
		case pkcs11.CKK_RSA:
			fmt.Printf("\nRSA sign/verify with %q (CKM_SHA256_RSA_PKCS):\n", ki.label)
			signAndVerify(p, sh, ki, pkcs11.CKM_SHA256_RSA_PKCS, data)
		case pkcs11.CKK_EC:
			fmt.Printf("\nECDSA sign/verify with %q (CKM_ECDSA_SHA256):\n", ki.label)
			signAndVerify(p, sh, ki, pkcs11.CKM_ECDSA_SHA256, data)
		case ckkMLDSA:
			fmt.Printf("\nML-DSA sign/verify with %q (CKM_CK_ML_DSA, vendor mechanism):\n", ki.label)
			signAndVerify(p, sh, ki, ckmMLDSA, data)
		}
	}
	for _, ki := range keys {
		if ki.class == pkcs11.CKO_SECRET_KEY && ki.keyType == pkcs11.CKK_AES {
			fmt.Printf("\nAES encrypt/decrypt with %q (CKM_AES_CBC_PAD):\n", ki.label)
			aesRoundTrip(p, sh, ki)
			break
		}
	}
	fmt.Println("\ndone")
}
