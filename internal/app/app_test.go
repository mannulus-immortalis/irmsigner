package app

import (
	"errors"
	"testing"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

type cryptoMock struct {
	certs      []*model.Certificate
	stamp      *model.StampImage
	stampText  []string
	stampX     float64
	stampY     float64
	pageW      float64
	pageH      float64
	signed     []byte
	signInfo   *model.SignatureInfo
	signCert   *model.Certificate
	signPass   string
	listCalls  int
	stampCalls int
	signCalls  int
	listErr    error
	stampErr   error
	signErr    error
}

type guiMock struct {
	certLists  [][]*model.Certificate
	passTitle  string
	password   string
	fileDrop   FileDropFunc
	spinnerErr error
}

func (m *guiMock) UpdateList(certs []*model.Certificate) {
	m.certLists = append(m.certLists, certs)
}

func (m *guiMock) RequestPass(title string) string {
	m.passTitle = title
	return m.password
}

func (m *guiMock) OnFileDrop(f FileDropFunc) { m.fileDrop = f }

func (m *guiMock) StartSpinner() (func(), error) {
	if m.spinnerErr != nil {
		return nil, m.spinnerErr
	}
	return func() {}, nil
}

func (*guiMock) ShowMessage(string, string) error { return nil }
func (*guiMock) Stop()                            {}
func (*guiMock) Run()                             {}

func (m *cryptoMock) ListHardwareCertificates() ([]*model.Certificate, error) {
	m.listCalls++
	return m.certs, m.listErr
}

func (m *cryptoMock) GetDefaultStampPos() (float64, float64) { return 10, 20 }

func (m *cryptoMock) GetPageSize([]byte, int) (float64, float64, error) {
	if m.pageW != 0 || m.pageH != 0 {
		return m.pageW, m.pageH, nil
	}
	return 1000, 1000, nil
}

func (m *cryptoMock) MakeIRMSStamp(text []string, x, y float64) (*model.StampImage, error) {
	m.stampX = x
	m.stampY = y
	return m.MakeCustomStamp(text, x, y)
}

func (m *cryptoMock) MakeCustomStamp(text []string, x, y float64) (*model.StampImage, error) {
	m.stampCalls++
	m.stampText = append([]string(nil), text...)
	if m.stampErr != nil {
		return nil, m.stampErr
	}
	if m.stamp == nil {
		m.stamp = &model.StampImage{LowerLeftX: x, LowerLeftY: y}
	}
	return m.stamp, nil
}

func (m *cryptoMock) SignPDF(data []byte, stamp *model.StampImage, info *model.SignatureInfo, cert *model.Certificate, password string) ([]byte, error) {
	m.signCalls++
	m.signInfo = info
	m.signCert = cert
	m.signPass = password
	if m.signErr != nil {
		return nil, m.signErr
	}
	return m.signed, nil
}

func TestUseCaseListCertificates(t *testing.T) {
	want := []*model.Certificate{{SerialNumber: "123"}}
	crypto := &cryptoMock{certs: want}
	uc := New(nil, crypto, nil)

	got, err := uc.ListCertificates()
	if err != nil {
		t.Fatalf("ListCertificates() error = %v", err)
	}
	if len(got) != 1 || got[0] != want[0] {
		t.Fatalf("ListCertificates() = %#v, want %#v", got, want)
	}
	if crypto.listCalls != 1 {
		t.Fatalf("ListHardwareCertificates calls = %d, want 1", crypto.listCalls)
	}
}

func TestUseCaseListCertificatesPropagatesError(t *testing.T) {
	wantErr := errors.New("token unavailable")
	uc := New(nil, &cryptoMock{listErr: wantErr}, nil)

	_, err := uc.ListCertificates()
	if !errors.Is(err, wantErr) {
		t.Fatalf("ListCertificates() error = %v, want %v", err, wantErr)
	}
}

func TestUseCaseRefreshCertificatesUpdatesGUI(t *testing.T) {
	certs := []*model.Certificate{{SerialNumber: "123"}}
	gui := &guiMock{}
	uc := New(nil, &cryptoMock{certs: certs}, gui)

	got, err := uc.RefreshCertificates()
	if err != nil {
		t.Fatalf("RefreshCertificates() error = %v", err)
	}
	if len(got) != 1 || got[0] != certs[0] {
		t.Fatalf("RefreshCertificates() = %#v", got)
	}
	if len(gui.certLists) != 1 || gui.certLists[0][0] != certs[0] {
		t.Fatalf("GUI certificate updates = %#v", gui.certLists)
	}
}

func TestUseCaseRegisterFileDropHandler(t *testing.T) {
	gui := &guiMock{}
	uc := New(nil, &cryptoMock{}, gui)

	if err := uc.RegisterFileDropHandler(); err != nil {
		t.Fatalf("RegisterFileDropHandler() error = %v", err)
	}
	if gui.fileDrop == nil {
		t.Fatal("file-drop callback was not registered")
	}
}

func TestUseCaseRequestPasswordFormatsCertificateTitle(t *testing.T) {
	gui := &guiMock{password: "secret"}
	cert := &model.Certificate{SerialNumber: "123", IssuedTo: "Alice"}
	uc := New(nil, &cryptoMock{}, gui)

	if got := uc.RequestPassword(cert); got != "secret" {
		t.Fatalf("RequestPassword() = %q, want secret", got)
	}
	if gui.passTitle != "[123] Alice" {
		t.Fatalf("password prompt title = %q, want [123] Alice", gui.passTitle)
	}
}

func TestUseCaseBuildStampUsesDefaultPosition(t *testing.T) {
	crypto := &cryptoMock{stamp: &model.StampImage{Image: []byte("stamp")}}
	uc := New(nil, crypto, nil)

	got, err := uc.BuildStamp([]string{"signed"})
	if err != nil {
		t.Fatalf("BuildStamp() error = %v", err)
	}
	if got != crypto.stamp {
		t.Fatalf("BuildStamp() returned unexpected stamp")
	}
	if crypto.stampCalls != 1 || len(crypto.stampText) != 1 || crypto.stampText[0] != "signed" {
		t.Fatalf("unexpected stamp call: calls=%d text=%v", crypto.stampCalls, crypto.stampText)
	}
}

func TestUseCaseBuildStampProvidesDefaultText(t *testing.T) {
	crypto := &cryptoMock{stamp: &model.StampImage{}}
	uc := New(nil, crypto, nil)

	if _, err := uc.BuildStamp(nil); err != nil {
		t.Fatalf("BuildStamp() error = %v", err)
	}
	if len(crypto.stampText) != 1 || crypto.stampText[0] != "Digitally signed by" {
		t.Fatalf("default stamp text = %v", crypto.stampText)
	}
}

func TestUseCaseSignDocument(t *testing.T) {
	cert := &model.Certificate{IssuedTo: "Alice"}
	crypto := &cryptoMock{
		stamp:  &model.StampImage{LowerLeftX: 350, LowerLeftY: 50, UpperRightX: 450, UpperRightY: 100},
		pageW:  400,
		pageH:  80,
		signed: []byte("signed pdf"),
	}
	uc := New(nil, crypto, nil)

	got, err := uc.SignDocument([]byte("pdf"), cert, "1234", []string{"custom"})
	if err != nil {
		t.Fatalf("SignDocument() error = %v", err)
	}
	if string(got) != "signed pdf" {
		t.Fatalf("SignDocument() = %q, want %q", got, "signed pdf")
	}
	if crypto.signCert != cert || crypto.signPass != "1234" {
		t.Fatalf("sign arguments were not forwarded")
	}
	if crypto.signInfo == nil || crypto.signInfo.Name != "Alice" {
		t.Fatalf("sign info = %#v", crypto.signInfo)
	}
	if crypto.stamp.LowerLeftX != 290 || crypto.stamp.UpperRightX != 390 ||
		crypto.stamp.LowerLeftY != 20 || crypto.stamp.UpperRightY != 70 {
		t.Fatalf("stamp bounds = (%v, %v)-(%v, %v), want (290, 20)-(390, 70)",
			crypto.stamp.LowerLeftX, crypto.stamp.LowerLeftY, crypto.stamp.UpperRightX, crypto.stamp.UpperRightY)
	}
}

func TestFindCertificateByThumbprintNormalizesCase(t *testing.T) {
	want := &model.Certificate{Thumbprint: "A1B2"}
	got, err := FindCertificateByThumbprint([]*model.Certificate{nil, want}, "a1b2")
	if err != nil {
		t.Fatalf("FindCertificateByThumbprint() error = %v", err)
	}
	if got != want {
		t.Fatalf("FindCertificateByThumbprint() = %p, want %p", got, want)
	}
}

func TestFindCertificateBySerialReturnsNotFound(t *testing.T) {
	_, err := FindCertificateBySerial([]*model.Certificate{{SerialNumber: "123"}}, "456")
	if !errors.Is(err, model.ErrCertNotFound) {
		t.Fatalf("FindCertificateBySerial() error = %v, want %v", err, model.ErrCertNotFound)
	}
}

func TestValidateFieldSignRequest(t *testing.T) {
	valid := model.FieldSignRequest{
		SigningFileStream:            "cGRm",
		SigningCertificateThumbprint: "A1B2",
		IsPdfSignatureVisual:         true,
		XCoordinate:                  10,
		YCoordinate:                  20,
	}

	tests := []struct {
		name  string
		edit  func(*model.FieldSignRequest)
		valid bool
	}{
		{name: "valid request", valid: true},
		{name: "empty stream", edit: func(req *model.FieldSignRequest) { req.SigningFileStream = "" }},
		{name: "empty thumbprint", edit: func(req *model.FieldSignRequest) { req.SigningCertificateThumbprint = "" }},
		{name: "negative x", edit: func(req *model.FieldSignRequest) { req.XCoordinate = -1 }},
		{name: "negative y", edit: func(req *model.FieldSignRequest) { req.YCoordinate = -1 }},
		{name: "non-visual signature", edit: func(req *model.FieldSignRequest) { req.IsPdfSignatureVisual = false }},
		{name: "timestamp", edit: func(req *model.FieldSignRequest) { req.IncludeTimestamp = true }},
		{name: "multi-sign", edit: func(req *model.FieldSignRequest) { req.MultiSign = true }},
		{name: "custom field image", edit: func(req *model.FieldSignRequest) { fieldImage := "image"; req.FieldImage = &fieldImage }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := valid
			if tt.edit != nil {
				tt.edit(&req)
			}
			err := ValidateFieldSignRequest(req)
			if tt.valid && err != nil {
				t.Fatalf("ValidateFieldSignRequest() error = %v", err)
			}
			if !tt.valid && !errors.Is(err, model.ErrInvalidRequest) {
				t.Fatalf("ValidateFieldSignRequest() error = %v, want %v", err, model.ErrInvalidRequest)
			}
		})
	}
}

func TestUseCaseSignDocumentRequiresCertificate(t *testing.T) {
	uc := New(nil, &cryptoMock{}, nil)

	_, err := uc.SignDocument([]byte("pdf"), nil, "1234", nil)
	if !errors.Is(err, model.ErrCertNotFound) {
		t.Fatalf("SignDocument() error = %v, want %v", err, model.ErrCertNotFound)
	}
}

func TestUseCaseSelectCertificateByThumbprint(t *testing.T) {
	want := &model.Certificate{Thumbprint: "A1B2"}
	uc := New(nil, &cryptoMock{}, nil)

	got, err := uc.SelectCertificateByThumbprint([]*model.Certificate{want}, "a1b2")
	if err != nil {
		t.Fatalf("SelectCertificateByThumbprint() error = %v", err)
	}
	if got != want {
		t.Fatalf("SelectCertificateByThumbprint() = %p, want %p", got, want)
	}
}

func TestUseCaseSignFieldDocumentBuildsMetadataAndStamp(t *testing.T) {
	cert := &model.Certificate{SerialNumber: "12345", IssuedTo: "Alice"}
	crypto := &cryptoMock{stamp: &model.StampImage{}, signed: []byte("signed")}
	uc := New(nil, crypto, nil)
	location, contact := "ME", "alice@example.test"
	req := model.FieldSignRequest{
		Reason:      "Contract",
		Location:    &location,
		ContactInfo: &contact,
		XCoordinate: 45,
		YCoordinate: 67,
	}

	got, err := uc.SignFieldDocument([]byte("pdf"), cert, "pin", req)
	if err != nil {
		t.Fatalf("SignFieldDocument() error = %v", err)
	}
	if string(got) != "signed" {
		t.Fatalf("SignFieldDocument() = %q, want signed", got)
	}
	if crypto.signCert != cert || crypto.signPass != "pin" {
		t.Fatal("signing arguments were not forwarded")
	}
	if crypto.signInfo == nil || crypto.signInfo.Reason != "Contract" ||
		crypto.signInfo.Location != location || crypto.signInfo.ContactInfo != contact {
		t.Fatalf("signature metadata = %#v", crypto.signInfo)
	}
	if crypto.stampX != 45 || crypto.stampY != 67 {
		t.Fatalf("stamp position = (%v, %v), want (45, 67)", crypto.stampX, crypto.stampY)
	}
	if len(crypto.stampText) != 2 || crypto.stampText[0] != "12345" {
		t.Fatalf("stamp text = %v, want serial suffix and timestamp", crypto.stampText)
	}
}

func TestUseCaseSignFieldDocumentDefaultsLocation(t *testing.T) {
	cert := &model.Certificate{SerialNumber: "123456789"}
	crypto := &cryptoMock{stamp: &model.StampImage{}}
	uc := New(nil, crypto, nil)

	_, err := uc.SignFieldDocument([]byte("pdf"), cert, "pin", model.FieldSignRequest{})
	if err != nil {
		t.Fatalf("SignFieldDocument() error = %v", err)
	}
	if crypto.signInfo.Location != "ME" {
		t.Fatalf("default signature location = %q, want ME", crypto.signInfo.Location)
	}
	if len(crypto.stampText) != 2 || crypto.stampText[0] != "23456789" {
		t.Fatalf("stamp text = %v, want last eight serial digits and timestamp", crypto.stampText)
	}
}
