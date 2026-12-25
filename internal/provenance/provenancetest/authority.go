// Package provenancetest makes signed records for tests, with an authority and
// logs of its own in the place of Sigstore's.
package provenancetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"time"

	"github.com/alvinneal/Agentic-Supply-Chain-Security/internal/provenance"
)

type object = map[string]any

// Authority signs records. The fields after At make them wrong.
type Authority struct {
	root, issuer *x509.Certificate
	issuerKey    *ecdsa.PrivateKey
	log, ct      *ecdsa.PrivateKey

	At                               time.Time
	Issuer, Email                    string
	Unlisted, Late, Unlogged         bool // certificate not in the list; logged after it ended; no promise of the log
	OtherLog                         bool // the log signed another text
	OtherSignature, OtherCertificate bool // the log holds another one by the same key
	OtherKey                         bool // the certificate is for another key
	ForgedPromise                    bool // not signed by the log
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func key() *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) }

func New() *Authority {
	a := &Authority{issuerKey: key(), log: key(), ct: key(), At: time.Now().Add(-time.Hour).Truncate(time.Second), Issuer: "https://token.actions.githubusercontent.com"}
	rootKey := key()
	ca := func(name string, parent *x509.Certificate, pub, signer *ecdsa.PrivateKey) *x509.Certificate {
		c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: a.At.Add(-time.Hour), NotAfter: a.At.Add(100 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		if parent == nil {
			parent = c
		}
		return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, c, parent, &pub.PublicKey, signer))))
	}
	a.root = ca("root", nil, rootKey, rootKey)
	a.issuer = ca("issuer", a.root, a.issuerKey, rootKey)
	return a
}

func public(k *ecdsa.PrivateKey) (der, id []byte) {
	der = must(x509.MarshalPKIXPublicKey(&k.PublicKey))
	sum := sha256.Sum256(der)
	return der, sum[:]
}

// Root trusts only this authority.
func (a *Authority) Root() (*provenance.Root, error) {
	valid := object{"start": a.At.Add(-time.Hour)}
	entry := func(k *ecdsa.PrivateKey) []object {
		der, id := public(k)
		return []object{{"publicKey": object{"rawBytes": der, "validFor": valid}, "logId": object{"keyId": id}}}
	}
	return provenance.ParseRoot(must(json.Marshal(object{"tlogs": entry(a.log), "ctlogs": entry(a.ct), "certificateAuthorities": []object{{"validFor": valid,
		"certChain": object{"certificates": []object{{"rawBytes": a.issuer.Raw}, {"rawBytes": a.root.Raw}}}}}})))
}

func sign(k *ecdsa.PrivateKey, b []byte) []byte {
	sum := sha256.Sum256(b)
	return must(ecdsa.SignASN1(rand.Reader, k, sum[:]))
}

func sized(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }

func (a *Authority) certificate(k *ecdsa.PrivateKey, repository string) []byte {
	c := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: a.At, NotAfter: a.At.Add(10 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	add := func(n int, s string) {
		c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, n}, Value: must(asn1.MarshalWithParams(s, "utf8"))})
	}
	if a.Email != "" {
		c.EmailAddresses = []string{a.Email}
	} else {
		c.URIs = []*url.URL{must(url.Parse(repository + "/.github/workflows/release.yml@refs/heads/main"))}
		add(12, repository)
	}
	add(8, a.Issuer)
	before := must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, c, a.issuer, &k.PublicKey, a.issuerKey))))
	if a.Unlisted {
		return before.Raw
	}
	_, id := public(a.ct)
	issuer := sha256.Sum256(a.issuer.RawSubjectPublicKeyInfo)
	stamp := binary.BigEndian.AppendUint64(nil, uint64(a.At.UnixMilli()))
	n := len(before.RawTBSCertificate)
	text := append([]byte{0, 0}, stamp...)
	text = append(append(text, 0, 1), issuer[:]...)
	text = append(append(text, byte(n>>16), byte(n>>8), byte(n)), before.RawTBSCertificate...)
	text = append(text, 0, 0)
	sct := append(append([]byte{0}, id...), stamp...)
	sct = append(append(sct, 0, 0, 4, 3), sized(sign(a.ct, text))...)
	c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: must(asn1.Marshal(sized(sized(sct))))})
	return must(x509.CreateCertificate(rand.Reader, c, a.issuer, &k.PublicKey, a.issuerKey))
}

func (a *Authority) record(repository, predicate, name, algorithm string, sum []byte) (statement, signature, certificate []byte, entry object) {
	k := key()
	certificate = a.certificate(k, repository)
	statement = must(json.Marshal(object{"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate, "subject": []object{{"name": name, "digest": object{algorithm: hex.EncodeToString(sum)}}}}))
	signature = sign(k, append([]byte("DSSEv1 28 application/vnd.in-toto+json "+itoa(len(statement))+" "), statement...))
	if a.OtherKey {
		signature = sign(key(), []byte("x"))
	}
	logged, loggedSignature, loggedCertificate := statement, signature, certificate
	if a.OtherSignature {
		loggedSignature = sign(k, []byte("x"))
	}
	if a.OtherCertificate {
		loggedCertificate = a.certificate(k, repository+"-other")
	}
	if a.OtherLog {
		logged = []byte("{}")
	}
	h := sha256.Sum256(logged)
	body := must(json.Marshal(object{"kind": "dsse", "spec": object{"payloadHash": object{"algorithm": "sha256", "value": hex.EncodeToString(h[:])},
		"signatures": []object{{"signature": loggedSignature, "verifier": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: loggedCertificate})}}}}))
	at := a.At.Add(time.Minute)
	if a.Late {
		at = a.At.Add(time.Hour)
	}
	_, id := public(a.log)
	promise := `{"body":"` + base64.StdEncoding.EncodeToString(body) + `","integratedTime":` + itoa(int(at.Unix())) + `,"logID":"` + hex.EncodeToString(id) + `","logIndex":7}`
	entry = object{"logIndex": "7", "logId": object{"keyId": id}, "integratedTime": itoa(int(at.Unix())), "canonicalizedBody": body}
	if !a.Unlogged {
		log := a.log
		if a.ForgedPromise {
			log = key()
		}
		entry["inclusionPromise"] = object{"signedEntryTimestamp": sign(log, []byte(promise))}
	}
	return
}

func itoa(n int) string { return string(must(json.Marshal(n))) }

// NPM is what npm answers for a package with this SHA-512.
func (a *Authority) NPM(repository, name string, sum []byte) []byte {
	const slsa = "https://slsa.dev/provenance/v1"
	p, s, c, e := a.record(repository, slsa, name, "sha512", sum)
	return must(json.Marshal(object{"attestations": []object{{"predicateType": slsa, "bundle": object{
		"verificationMaterial": object{"certificate": object{"rawBytes": c}, "tlogEntries": []object{e}},
		"dsseEnvelope":         object{"payload": p, "payloadType": "application/vnd.in-toto+json", "signatures": []object{{"sig": s}}}}}}}))
}

// PyPI is what PyPI answers for a file with this SHA-256.
func (a *Authority) PyPI(repository, name string, sum []byte) []byte {
	p, s, c, e := a.record(repository, "https://docs.pypi.org/attestations/publish/v1", name, "sha256", sum)
	return must(json.Marshal(object{"attestation_bundles": []object{{"attestations": []object{{
		"envelope": object{"statement": p, "signature": s}, "verification_material": object{"certificate": c, "transparency_entries": []object{e}}}}}}}))
}

// UseLogs takes over the logs of another authority, as if they had accepted what
// this one makes.
func (a *Authority) UseLogs(b *Authority) { a.log, a.ct = b.log, b.ct }
