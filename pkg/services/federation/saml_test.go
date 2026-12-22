package federation

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"
)

func testKey(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(100), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func TestSignedEncryptedLogin(t *testing.T) {
	origin := "https://dashboard.example.org"
	issuer, _ := url.Parse("https://id.example.org/realms/test")
	key, crt := testKey(t)
	idp := saml.IdentityProvider{Key: key, Signer: key, Certificate: crt, MetadataURL: *issuer, SSOURL: *issuer.JoinPath("protocol/saml"), SignatureMethod: dsig.RSASHA256SignatureMethod}
	enc := xmlenc.OAEP()
	enc.BlockCipher = xmlenc.AES256GCM
	enc.DigestMethod = xmlenc.SHA256
	idp.AssertionEncrypter = enc
	metadata, err := xml.Marshal(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	sk, sc := testKey(t)
	sp, err := newSP(Config{Issuer: issuer.String(), Origin: origin, Metadata: string(metadata),
		PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(sk)})),
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sc.Raw}))})
	if err != nil {
		t.Fatal(err)
	}
	db := &mockDB{}
	tok := strings.Repeat("b", 50)
	st := &Store{database: db, kv: db, targets: []Target{{GroupID: viewer, GroupName: "readers", Role: "Viewer", Token: tok, BaseURL: "http://private/scim/v2"}}, apply: db.apply}
	err = st.transaction(st.targets[0])(t.Context(), true, func(s *state) error {
		s.Users[uid] = &entry{Data: attrs{"externalId": uid, "userName": "from-scim", "active": true}}
		s.Group = &entry{Data: attrs{"externalId": viewer, "displayName": "readers", "members": []any{map[string]any{"value": uid}}}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := Server{store: st, sp: sp, pending: map[string]request{}}
	calls := 0
	h := srv.Browser(http.NotFoundHandler(), func(_ http.ResponseWriter, _ *http.Request, r Ref, p Profile) error {
		calls++
		if r.ID != 42 || p.Role != "Viewer" || p.Login != "from-scim" {
			t.Error("wrong identity")
		}
		return nil
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/login/saml", nil))
	redirect, err := w.Result().Location()
	if err != nil || redirect.Query().Get("Signature") == "" {
		t.Fatal("missing signed redirect")
	}
	relay := redirect.Query().Get("RelayState")
	reqID := srv.pending[relay].ID
	now := time.Now().UTC()
	target := sp.AcsURL.String()
	a := saml.Assertion{ID: "test-assertion", Version: "2.0", IssueInstant: now, Issuer: saml.Issuer{Value: issuer.String()},
		Subject:         &saml.Subject{NameID: &saml.NameID{Value: "untrusted-login-name"}, SubjectConfirmations: []saml.SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer", SubjectConfirmationData: &saml.SubjectConfirmationData{NotOnOrAfter: now.Add(time.Minute), Recipient: target, InResponseTo: reqID}}}},
		Conditions:      &saml.Conditions{NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(time.Minute), AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: sp.EntityID}}}},
		AuthnStatements: []saml.AuthnStatement{{AuthnInstant: now, SessionIndex: "sample"}},
		AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{
			{Name: "keycloakId", Values: []saml.AttributeValue{{Value: uid}}},
			{Name: "groups", Values: []saml.AttributeValue{{Value: "/readers"}}},
		}}},
	}
	req := saml.IdpAuthnRequest{IDP: &idp, Request: saml.AuthnRequest{ID: reqID}, SPSSODescriptor: &sp.Metadata().SPSSODescriptors[0], ACSEndpoint: &saml.IndexedEndpoint{Location: target}, Assertion: &a, Now: now}
	if err = req.MakeResponse(); err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	doc.SetRoot(req.ResponseEl)
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "EncryptedAssertion") || !strings.Contains(string(raw), "xmlenc11#aes256-gcm") || !strings.Contains(string(raw), "xmlenc#sha256") {
		t.Fatal("expected encrypted assertion")
	}
	for _, code := range []int{303, 400} {
		form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {relay}}
		r := httptest.NewRequest("POST", target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(w.Result().Cookies()[0])
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		if out.Code != code {
			t.Fatalf("ACS %d: %s", out.Code, out.Body.String())
		}
	}
	if calls != 1 {
		t.Fatal("replay")
	}
}
