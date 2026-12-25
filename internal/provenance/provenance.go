// Package provenance checks the signed records that npm and PyPI keep of where a
// package was built. They are in the format of Sigstore: the build service gets a
// certificate that is valid for minutes and names the code repository, and a public
// log confirms that the signature was made in that time.
//
// Nothing here uses the network, and nothing a registry says is believed.
package provenance

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Record is what a valid signature proves.
type Record struct {
	// Source is the repository, such as https://github.com/modelcontextprotocol/servers.
	// Google signs with an account instead: "the Google account NAME".
	Source   string
	Workflow string // file in it that built the package
	Commit   string
	Time     time.Time
	Subjects []Subject
}

// Subject is a file the record is about.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Has reports whether the record is about this file.
func (r *Record) Has(name, algorithm, sum string) bool {
	return sum != "" && slices.ContainsFunc(r.Subjects, func(s Subject) bool { return s.Name == name && s.Digest[algorithm] == sum })
}

// ErrUnknown is a record this version cannot judge, such as one of a new log.
var ErrUnknown = errors.New("it was made in a way this version does not know")

// The build services whose certificates name the repository.
var issuers = []string{"https://token.actions.githubusercontent.com", "https://gitlab.com"}

// trustedRoot are the public keys of Sigstore. Its source is the target
// trusted_root.json of https://tuf-repo-cdn.sigstore.dev, as npm ships it.
//
//go:embed trusted_root.json
var trustedRoot []byte

// Root is whom to believe.
type Root struct {
	authorities []authority
	logs, ct    []logKey
}

type authority struct {
	period
	chain []*x509.Certificate // from the one that signs to the root
}

type logKey struct {
	period
	id  []byte
	key *ecdsa.PublicKey
}

type period struct {
	Start time.Time
	End   *time.Time
}

func (p period) at(t time.Time) bool { return !t.Before(p.Start) && (p.End == nil || !t.After(*p.End)) }

// Sigstore returns the public instance, which npm and PyPI use.
func Sigstore() (*Root, error) { return ParseRoot(trustedRoot) }

// ParseRoot reads the format of trusted_root.json.
func ParseRoot(b []byte) (*Root, error) {
	type logEntry struct {
		PublicKey struct {
			RawBytes []byte
			ValidFor period
		}
		LogID struct{ KeyID []byte }
	}
	var f struct {
		Tlogs, Ctlogs          []logEntry
		CertificateAuthorities []struct {
			CertChain struct{ Certificates []struct{ RawBytes []byte } }
			ValidFor  period
		}
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	keys := func(l []logEntry) (out []logKey, err error) {
		for _, e := range l {
			k, err := x509.ParsePKIXPublicKey(e.PublicKey.RawBytes)
			if err != nil {
				return nil, err
			}
			// Logs with other keys belong to a newer format.
			if ec, ok := k.(*ecdsa.PublicKey); ok {
				out = append(out, logKey{e.PublicKey.ValidFor, e.LogID.KeyID, ec})
			}
		}
		return out, nil
	}
	r := &Root{}
	var err error
	if r.logs, err = keys(f.Tlogs); err != nil {
		return nil, err
	}
	if r.ct, err = keys(f.Ctlogs); err != nil {
		return nil, err
	}
	for _, c := range f.CertificateAuthorities {
		a := authority{period: c.ValidFor}
		for _, x := range c.CertChain.Certificates {
			cert, err := x509.ParseCertificate(x.RawBytes)
			if err != nil {
				return nil, err
			}
			a.chain = append(a.chain, cert)
		}
		if len(a.chain) == 0 {
			return nil, errors.New("an authority without certificates")
		}
		r.authorities = append(r.authorities, a)
	}
	return r, nil
}

// signedRecord is a record in the parts that npm and PyPI name differently.
type signedRecord struct {
	payload, signature, certificate []byte
	entry                           logEntry
}

type logEntry struct {
	LogIndex         json.Number
	LogID            struct{ KeyID []byte }
	KindVersion      struct{ Kind string }
	IntegratedTime   json.Number
	InclusionPromise *struct{ SignedEntryTimestamp []byte }
	Canonicalized    []byte `json:"canonicalizedBody"`
}

const (
	payloadType = "application/vnd.in-toto+json"
	pypiPublish = "https://docs.pypi.org/attestations/publish/v1"
)

// NPM checks the answer of npm for one version of a package. It returns nil if
// that holds no record of a build.
func (r *Root) NPM(b []byte) (*Record, error) {
	type raw struct{ RawBytes []byte }
	var f struct {
		Attestations []struct {
			PredicateType string
			Bundle        struct {
				VerificationMaterial struct {
					Certificate          *raw
					X509CertificateChain struct{ Certificates []raw }
					TlogEntries          []logEntry
				}
				DsseEnvelope struct {
					Payload     []byte
					PayloadType string
					Signatures  []struct{ Sig []byte }
				}
			}
		}
	}
	if json.Unmarshal(b, &f) != nil {
		return nil, errors.New("it is damaged")
	}
	for _, a := range f.Attestations {
		if !strings.HasPrefix(a.PredicateType, "https://slsa.dev/provenance/") {
			continue // npm's own signature says nothing about the publisher
		}
		m, e := a.Bundle.VerificationMaterial, a.Bundle.DsseEnvelope
		if m.Certificate == nil && len(m.X509CertificateChain.Certificates) > 0 {
			m.Certificate = &m.X509CertificateChain.Certificates[0]
		}
		if m.Certificate == nil || len(m.TlogEntries) != 1 || len(e.Signatures) != 1 || e.PayloadType != payloadType {
			return nil, ErrUnknown
		}
		return r.check(signedRecord{e.Payload, e.Signatures[0].Sig, m.Certificate.RawBytes, m.TlogEntries[0]}, a.PredicateType)
	}
	return nil, nil
}

// PyPI does the same with PyPI's answer for one file.
func (r *Root) PyPI(b []byte) (*Record, error) {
	var f struct {
		Bundles []struct {
			Attestations []struct {
				Envelope             struct{ Statement, Signature []byte }
				VerificationMaterial struct {
					Certificate         []byte
					TransparencyEntries []logEntry `json:"transparency_entries"`
				} `json:"verification_material"`
			}
		} `json:"attestation_bundles"`
	}
	if json.Unmarshal(b, &f) != nil {
		return nil, errors.New("it is damaged")
	}
	for _, l := range f.Bundles {
		for _, a := range l.Attestations {
			var s struct{ PredicateType string }
			if json.Unmarshal(a.Envelope.Statement, &s) != nil || s.PredicateType != pypiPublish {
				continue
			}
			if len(a.VerificationMaterial.TransparencyEntries) != 1 {
				return nil, ErrUnknown
			}
			return r.check(signedRecord{a.Envelope.Statement, a.Envelope.Signature, a.VerificationMaterial.Certificate, a.VerificationMaterial.TransparencyEntries[0]}, pypiPublish)
		}
	}
	return nil, nil
}

func (r *Root) check(s signedRecord, predicate string) (*Record, error) {
	cert, err := x509.ParseCertificate(s.certificate)
	if err != nil {
		return nil, errors.New("its certificate is damaged")
	}
	at, err := r.logged(&s)
	if err != nil {
		return nil, err
	}
	issuer, err := r.issued(cert, at)
	if err != nil {
		return nil, err
	}
	if err := r.listed(cert, issuer); err != nil {
		return nil, err
	}
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, ErrUnknown
	}
	message := fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(s.payload), s.payload)
	if sum := sha256.Sum256(message); !ecdsa.VerifyASN1(key, sum[:], s.signature) {
		return nil, errors.New("its signature is wrong")
	}

	var p struct {
		PredicateType string
		Subject       []Subject
	}
	if json.Unmarshal(s.payload, &p) != nil || p.PredicateType != predicate || len(p.Subject) == 0 {
		return nil, errors.New("it is about something else")
	}
	out := &Record{Source: extension(cert, 12), Commit: extension(cert, 13), Time: at, Subjects: p.Subject}
	// Certificates are also given to people, by address. PyPI accepts those of
	// Google, npm none.
	if predicate == pypiPublish && extension(cert, 8) == "https://accounts.google.com" && len(cert.EmailAddresses) == 1 {
		out.Source = "the Google account " + cert.EmailAddresses[0]
		return out, nil
	}
	if !slices.Contains(issuers, extension(cert, 8)) {
		return nil, errors.New("it was not made by a build service that is known")
	}
	if u, err := url.Parse(out.Source); err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") == "" {
		return nil, errors.New("it names no repository")
	}
	if len(cert.URIs) == 1 {
		w, _, _ := strings.Cut(cert.URIs[0].String(), "@")
		out.Workflow = strings.TrimLeft(strings.TrimPrefix(w, out.Source), "/")
	}
	return out, nil
}

// extension reads what Sigstore's authority writes into a certificate, see
// https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md
func extension(c *x509.Certificate, n int) string {
	id := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, n}
	for _, e := range c.Extensions {
		if e.Id.Equal(id) {
			var s string
			if rest, err := asn1.UnmarshalWithParams(e.Value, &s, "utf8"); err != nil || len(rest) > 0 {
				return ""
			}
			return s
		}
	}
	return ""
}

// logged checks that the public log promises to hold exactly this signature, and
// returns the time at which it was added.
func (r *Root) logged(s *signedRecord) (time.Time, error) {
	none := time.Time{}
	e := &s.entry
	if e.InclusionPromise == nil {
		return none, ErrUnknown
	}
	i := slices.IndexFunc(r.logs, func(k logKey) bool { return bytes.Equal(k.id, e.LogID.KeyID) })
	if i < 0 {
		return none, ErrUnknown
	}
	seconds, err := strconv.ParseInt(e.IntegratedTime.String(), 10, 64)
	index, err2 := strconv.ParseInt(e.LogIndex.String(), 10, 64)
	if err != nil || err2 != nil {
		return none, errors.New("its log entry is damaged")
	}
	// The order of the fields is part of the signed text.
	promise, _ := json.Marshal(struct {
		Body           []byte `json:"body"`
		IntegratedTime int64  `json:"integratedTime"`
		LogID          string `json:"logID"`
		LogIndex       int64  `json:"logIndex"`
	}{e.Canonicalized, seconds, hex.EncodeToString(e.LogID.KeyID), index})
	at := time.Unix(seconds, 0)
	if sum := sha256.Sum256(promise); !r.logs[i].at(at) || !ecdsa.VerifyASN1(r.logs[i].key, sum[:], e.InclusionPromise.SignedEntryTimestamp) {
		return none, errors.New("the public log does not confirm it")
	}

	type hash struct{ Algorithm, Value string }
	var body struct {
		Kind string
		Spec struct {
			PayloadHash hash // kind dsse
			Signatures  []struct {
				Signature []byte
				Verifier  []byte
			}
			Content struct { // kind intoto
				PayloadHash hash
				Envelope    struct {
					Signatures []struct{ Sig, PublicKey []byte }
				}
			}
		}
	}
	if json.Unmarshal(e.Canonicalized, &body) != nil {
		return none, errors.New("its log entry is damaged")
	}
	var h hash
	var signature, verifier []byte
	switch {
	case body.Kind == "dsse" && len(body.Spec.Signatures) == 1:
		h, signature, verifier = body.Spec.PayloadHash, body.Spec.Signatures[0].Signature, body.Spec.Signatures[0].Verifier
	case body.Kind == "intoto" && len(body.Spec.Content.Envelope.Signatures) == 1:
		x := body.Spec.Content.Envelope.Signatures[0]
		h, verifier = body.Spec.Content.PayloadHash, x.PublicKey
		signature, _ = base64.StdEncoding.DecodeString(string(x.Sig)) // encoded twice
	default:
		return none, ErrUnknown
	}
	p, _ := pem.Decode(verifier)
	sum := sha256.Sum256(s.payload)
	if h.Algorithm != "sha256" || h.Value != hex.EncodeToString(sum[:]) || !bytes.Equal(signature, s.signature) || p == nil || !bytes.Equal(p.Bytes, s.certificate) {
		return none, errors.New("the public log holds something else")
	}
	return at, nil
}

// issued checks that Sigstore's authority made the certificate, and that it was
// valid when the log saw it. It returns the certificate that signed it.
func (r *Root) issued(c *x509.Certificate, at time.Time) (*x509.Certificate, error) {
	for _, a := range r.authorities {
		if !a.at(at) {
			continue
		}
		roots, between := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(a.chain[len(a.chain)-1])
		for _, x := range a.chain[:len(a.chain)-1] {
			between.AddCert(x)
		}
		chains, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
		if err == nil && len(chains[0]) > 1 {
			return chains[0][1], nil
		}
	}
	return nil, errors.New("its certificate was not made by Sigstore, or not valid at that time")
}

var (
	sctID      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	extensions = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3}
)

// listed checks that the certificate is in a public list of certificates, so that
// the authority could not make one in secret (RFC 6962).
func (r *Root) listed(c, issuer *x509.Certificate) error {
	bad := errors.New("its certificate is not in the public list")
	i := slices.IndexFunc(c.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(sctID) })
	if i < 0 {
		return bad
	}
	var list []byte
	if rest, err := asn1.Unmarshal(c.Extensions[i].Value, &list); err != nil || len(rest) > 0 {
		return bad
	}
	tbs, err := withoutSCT(c.RawTBSCertificate)
	if err != nil {
		return bad
	}
	issuerKey := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	next := func(b *[]byte, n int) []byte {
		if len(*b) < n {
			*b = nil
			return nil
		}
		out := (*b)[:n]
		*b = (*b)[n:]
		return out
	}
	sized := func(b *[]byte) []byte {
		n := next(b, 2)
		if n == nil {
			return nil
		}
		return next(b, int(binary.BigEndian.Uint16(n)))
	}
	all := sized(&list)
	for len(all) > 0 {
		s := sized(&all)
		version, id, stamp := next(&s, 1), next(&s, 32), next(&s, 8)
		more := sized(&s)
		kind, signature := next(&s, 2), sized(&s)
		if signature == nil || len(s) > 0 || version[0] != 0 || !bytes.Equal(kind, []byte{4, 3}) { // SHA-256 with ECDSA
			continue
		}
		at := time.UnixMilli(int64(binary.BigEndian.Uint64(stamp)))
		signed := bytes.Join([][]byte{{0, 0}, stamp, {0, 1}, issuerKey[:], {byte(len(tbs) >> 16), byte(len(tbs) >> 8), byte(len(tbs))}, tbs,
			binary.BigEndian.AppendUint16(nil, uint16(len(more))), more}, nil)
		sum := sha256.Sum256(signed)
		for _, k := range r.ct {
			if bytes.Equal(k.id, id) && k.at(at) && ecdsa.VerifyASN1(k.key, sum[:], signature) {
				return nil
			}
		}
	}
	return bad
}

// withoutSCT gives the certificate as it was when the list signed it.
func withoutSCT(tbs []byte) ([]byte, error) {
	var outer asn1.RawValue
	if rest, err := asn1.Unmarshal(tbs, &outer); err != nil || len(rest) > 0 {
		return nil, errors.New("damaged")
	}
	var body []byte
	for rest := outer.Bytes; len(rest) > 0; {
		var v asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &v); err != nil {
			return nil, err
		}
		if v.Class != extensions.Class || v.Tag != extensions.Tag {
			body = append(body, v.FullBytes...)
			continue
		}
		var l []asn1.RawValue
		if _, err := asn1.Unmarshal(v.Bytes, &l); err != nil {
			return nil, err
		}
		var kept []byte
		for _, x := range l {
			var id asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(x.Bytes, &id); err != nil {
				return nil, err
			}
			if !id.Equal(sctID) {
				kept = append(kept, x.FullBytes...)
			}
		}
		seq, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: kept})
		if err != nil {
			return nil, err
		}
		seq, err = asn1.Marshal(asn1.RawValue{Class: extensions.Class, Tag: extensions.Tag, IsCompound: true, Bytes: seq})
		if err != nil {
			return nil, err
		}
		body = append(body, seq...)
	}
	return asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
}
