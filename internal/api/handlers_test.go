package api

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/mannulus-immortalis/irmsigner/internal/app"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

type certificateCryptoMock struct {
	certs []*model.Certificate
	err   error
}

func (m *certificateCryptoMock) ListHardwareCertificates() ([]*model.Certificate, error) {
	return m.certs, m.err
}

func (*certificateCryptoMock) GetDefaultStampPos() (float64, float64) { return 0, 0 }
func (*certificateCryptoMock) GetPageSize([]byte, int) (float64, float64, error) {
	return 0, 0, nil
}
func (*certificateCryptoMock) MakeIRMSStamp([]string, float64, float64) (*model.StampImage, error) {
	return nil, nil
}
func (*certificateCryptoMock) MakeCustomStamp([]string, float64, float64) (*model.StampImage, error) {
	return nil, nil
}
func (*certificateCryptoMock) SignPDF([]byte, *model.StampImage, *model.SignatureInfo, *model.Certificate, string) ([]byte, error) {
	return nil, nil
}

func newCertificateTestAPI(certs []*model.Certificate, err error) *api {
	logger := zerolog.Nop()
	return newCertificateTestAPIWithLogger(certs, err, &logger)
}

func newCertificateTestAPIWithLogger(certs []*model.Certificate, err error, logger *zerolog.Logger) *api {
	useCase := app.New(nil, &certificateCryptoMock{certs: certs, err: err}, nil)
	return New(logger, &model.Config{}, useCase)
}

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

func TestGetSelectedCertificateReturnsFirstMatch(t *testing.T) {
	first := &model.Certificate{SerialNumber: "123", IssuedTo: "Alice", Thumbprint: "first"}
	second := &model.Certificate{SerialNumber: "456", IssuedTo: "Alice", Thumbprint: "second"}
	a := newCertificateTestAPI([]*model.Certificate{nil, first, second}, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/selectedCertificate?issuedTo=Alice%3Afalse", nil)
	rec := httptest.NewRecorder()

	a.r.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body)
	}
	var item model.CertificateItem
	if err := json.Unmarshal(rec.Body.Bytes(), &item); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if item.SerialNumber != first.SerialNumber || item.Thumbprint != first.Thumbprint {
		t.Fatalf("selected certificate = %#v, want first matching certificate", item)
	}
}

func TestGetSelectedCertificateLogsWhenFlagIsTrue(t *testing.T) {
	cert := &model.Certificate{SerialNumber: "123", IssuedTo: "Alice", Thumbprint: "ABCD"}
	var logs bytes.Buffer
	logger := zerolog.New(&logs)
	a := newCertificateTestAPIWithLogger([]*model.Certificate{cert}, nil, &logger)
	req := httptest.NewRequest(http.MethodGet, "/api/selectedCertificate?issuedTo=Alice%3Atrue", nil)
	rec := httptest.NewRecorder()

	a.r.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(logs.String(), cert.Thumbprint) {
		t.Fatalf("selected certificate was not logged: %s", logs.String())
	}
}

func TestGetSelectedCertificateHandlesMissingCertificate(t *testing.T) {
	a := newCertificateTestAPI([]*model.Certificate{{IssuedTo: "Bob"}}, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/selectedCertificate?issuedTo=Alice%3Afalse", nil)
	rec := httptest.NewRecorder()

	a.r.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestGetSelectedCertificateHandlesListError(t *testing.T) {
	a := newCertificateTestAPI(nil, errors.New("device unavailable"))
	req := httptest.NewRequest(http.MethodGet, "/api/selectedCertificate?issuedTo=Alice%3Afalse", nil)
	rec := httptest.NewRecorder()

	a.r.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
}

func TestGetSelectedCertificateRequiresIssuedTo(t *testing.T) {
	a := newCertificateTestAPI(nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/selectedCertificate", nil)
	rec := httptest.NewRecorder()

	a.r.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestPDFSignRouteUsesFieldSignHandler(t *testing.T) {
	a := newCertificateTestAPI(nil, nil)
	for _, route := range a.r.Routes() {
		if route.Method == http.MethodPost && route.Path == "/api/pdfsign" {
			return
		}
	}
	t.Fatal("POST /api/pdfsign is not registered with SignFile")
}

func TestUnimplementedSigningRoutesReturnNotImplemented(t *testing.T) {
	a := newCertificateTestAPI(nil, nil)
	for _, path := range []string{"/api/SignBytes", "/api/XmlXadesSign"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			rec := httptest.NewRecorder()

			a.r.ServeHTTP(rec, req)

			if rec.Code != http.StatusNotImplemented {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotImplemented)
			}
			var body model.ErrorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if body.Error != "not implemented" {
				t.Fatalf("error = %q, want %q", body.Error, "not implemented")
			}
		})
	}
}
