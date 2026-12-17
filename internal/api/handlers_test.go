package api

import (
	"crypto/x509"
	"testing"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

func TestCertificateItemHandlesMissingX509Certificate(t *testing.T) {
	cert := &model.Certificate{SerialNumber: "123", IssuedTo: "Alice", Thumbprint: "ABCD"}

	item, ok := certificateItem(cert, 4)
	if !ok {
		t.Fatal("certificateItem() rejected a non-nil certificate")
	}
	if item.Id != 4 || item.SerialNumber != cert.SerialNumber || item.IssuedTo != cert.IssuedTo {
		t.Fatalf("certificateItem() = %#v", item)
	}
	if item.OID != "" || item.IssuedBy != "" || item.NotBefore != "" || item.NotAfter != "" {
		t.Fatalf("missing X509 data should remain empty: %#v", item)
	}
}

func TestCertificateItemHandlesMissingPolicyIdentifiers(t *testing.T) {
	cert := &model.Certificate{X509Cert: &x509.Certificate{}}

	item, ok := certificateItem(cert, 0)
	if !ok {
		t.Fatal("certificateItem() rejected a non-nil certificate")
	}
	if item.OID != "" {
		t.Fatalf("OID = %q, want empty", item.OID)
	}
}

func TestCertificateItemSkipsNilCertificate(t *testing.T) {
	if _, ok := certificateItem(nil, 0); ok {
		t.Fatal("certificateItem() accepted a nil certificate")
	}
}
