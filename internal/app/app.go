package app

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

// CryptoPort defines the dependency boundary for the application layer.
// It intentionally mirrors the existing crypto capabilities without depending
// on GTK or HTTP transport details.
type CryptoPort interface {
	ListHardwareCertificates() ([]*model.Certificate, error)
	GetDefaultStampPos() (x, y float64)
	GetPageSize(data []byte, pageNum int) (x, y float64, err error)
	MakeIRMSStamp(text []string, x, y float64) (*model.StampImage, error)
	MakeCustomStamp(text []string, x, y float64) (*model.StampImage, error)
	SignPDF(data []byte, stamp *model.StampImage, signInfo *model.SignatureInfo, cert *model.Certificate, password string) ([]byte, error)
}

type FileDropFunc func(filename, certSerial string) error

// GUIAdapter abstracts the UI layer so the app logic can remain testable.
type GUIAdapter interface {
	UpdateList(list []*model.Certificate)
	RequestPass(certTitle string) string
	OnFileDrop(f FileDropFunc)
	StartSpinner() (func(), error)
	ShowMessage(text, status string) error
	Stop()
	Run()
}

// UseCase is the application layer that owns the high-level workflow while
// keeping transport and hardware logic behind interfaces.
type UseCase struct {
	cfg    *model.Config
	crypto CryptoPort
	gui    GUIAdapter
}

func New(cfg *model.Config, crypto CryptoPort, gui GUIAdapter) *UseCase {
	return &UseCase{cfg: cfg, crypto: crypto, gui: gui}
}

func (u *UseCase) ListCertificates() ([]*model.Certificate, error) {
	if u.crypto == nil {
		return nil, fmt.Errorf("crypto service is nil")
	}
	return u.crypto.ListHardwareCertificates()
}

func (u *UseCase) RefreshCertificates() ([]*model.Certificate, error) {
	certs, err := u.ListCertificates()
	if err != nil {
		return nil, err
	}
	if u.gui != nil {
		u.gui.UpdateList(certs)
	}
	return certs, nil
}

func (u *UseCase) RegisterFileDropHandler() error {
	if u.gui == nil {
		return fmt.Errorf("GUI adapter is nil")
	}
	u.gui.OnFileDrop(u.SignDroppedFile)
	return nil
}

func (u *UseCase) RequestPassword(cert *model.Certificate) string {
	if u.gui == nil || cert == nil {
		return ""
	}
	title := cert.IssuedTo
	if cert.X509Cert != nil && cert.X509Cert.Subject.CommonName != "" {
		title = cert.X509Cert.Subject.CommonName
	}
	return u.gui.RequestPass("[" + cert.SerialNumber + "] " + title)
}

func (u *UseCase) StartSpinner() (func(), error) {
	if u.gui == nil {
		return nil, fmt.Errorf("GUI adapter is nil")
	}
	return u.gui.StartSpinner()
}

func (u *UseCase) SignDroppedFile(inputFilename, certSerial string) error {
	certs, err := u.ListCertificates()
	if err != nil {
		return err
	}
	cert, err := FindCertificateBySerial(certs, certSerial)
	if err != nil {
		return model.ErrCertNotFound
	}

	data, err := os.ReadFile(inputFilename)
	if err != nil {
		return err
	}
	outputFilename, err := UniqueSignedFilename(inputFilename, time.Now())
	if err != nil {
		return err
	}

	password := u.RequestPassword(cert)
	if password == "" {
		return model.ErrPasswordRequired
	}
	stopSpinner, err := u.StartSpinner()
	if err != nil {
		return err
	}
	if stopSpinner != nil {
		defer stopSpinner()
	}

	signed, err := u.SignDocument(data, cert, password, []string{
		"Digitally signed by",
		cert.IssuedTo,
		time.Now().Format("2006-01-02 15:04:05Z07:00"),
	})
	if err != nil {
		return err
	}
	file, err := os.OpenFile(outputFilename, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0666)
	if err != nil {
		return err
	}
	if _, err := file.Write(signed); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func (u *UseCase) BuildStamp(text []string) (*model.StampImage, error) {
	if u.crypto == nil {
		return nil, fmt.Errorf("crypto service is nil")
	}
	if len(text) == 0 {
		text = []string{"Digitally signed by"}
	}

	x, y := u.crypto.GetDefaultStampPos()
	return u.crypto.MakeCustomStamp(text, x, y)
}

func (u *UseCase) SignDocument(data []byte, cert *model.Certificate, password string, text []string) ([]byte, error) {
	if u.crypto == nil {
		return nil, fmt.Errorf("crypto service is nil")
	}
	if cert == nil {
		return nil, model.ErrCertNotFound
	}
	if len(text) == 0 {
		text = []string{
			"Digitally signed by",
			cert.IssuedTo,
			time.Now().Format("2006-01-02 15:04:05Z07:00"),
		}
	}

	stamp, err := u.BuildStamp(text)
	if err != nil {
		return nil, err
	}

	pageW, pageH, err := u.crypto.GetPageSize(data, 1)
	if err != nil {
		return nil, err
	}
	if stamp.UpperRightX >= pageW {
		d := stamp.UpperRightX - pageW + 10
		stamp.LowerLeftX -= d
		stamp.UpperRightX -= d
	}
	if stamp.UpperRightY >= pageH {
		d := stamp.UpperRightY - pageH + 10
		stamp.LowerLeftY -= d
		stamp.UpperRightY -= d
	}

	signInfo := &model.SignatureInfo{Name: cert.IssuedTo}
	return u.crypto.SignPDF(data, stamp, signInfo, cert, password)
}

func (u *UseCase) SelectCertificateByThumbprint(certs []*model.Certificate, thumbprint string) (*model.Certificate, error) {
	return FindCertificateByThumbprint(certs, thumbprint)
}

func (u *UseCase) SignFieldDocument(data []byte, cert *model.Certificate, password string, req model.FieldSignRequest) ([]byte, error) {
	if u.crypto == nil {
		return nil, fmt.Errorf("crypto service is nil")
	}
	if cert == nil {
		return nil, model.ErrCertNotFound
	}

	stampText := []string{
		cert.SerialNumber[max(0, len(cert.SerialNumber)-8):],
		time.Now().Format("02.01.2006 15:04:05"),
	}
	stamp, err := u.crypto.MakeIRMSStamp(stampText, float64(req.XCoordinate), float64(req.YCoordinate))
	if err != nil {
		return nil, err
	}

	signInfo := &model.SignatureInfo{Reason: req.Reason, Location: "ME"}
	if req.Location != nil {
		signInfo.Location = *req.Location
	}
	if req.ContactInfo != nil {
		signInfo.ContactInfo = *req.ContactInfo
	}

	return u.crypto.SignPDF(data, stamp, signInfo, cert, password)
}

func FindCertificateByThumbprint(certs []*model.Certificate, thumbprint string) (*model.Certificate, error) {
	thumbprint = strings.ToLower(thumbprint)
	for _, cert := range certs {
		if cert != nil && strings.ToLower(cert.Thumbprint) == thumbprint {
			return cert, nil
		}
	}
	return nil, model.ErrCertNotFound
}

func FindCertificateBySerial(certs []*model.Certificate, serial string) (*model.Certificate, error) {
	serial = strings.ToLower(serial)
	for _, cert := range certs {
		if cert != nil && strings.ToLower(cert.SerialNumber) == serial {
			return cert, nil
		}
	}
	return nil, model.ErrCertNotFound
}

func ValidateFieldSignRequest(req model.FieldSignRequest) error {
	if strings.TrimSpace(req.SigningFileStream) == "" ||
		strings.TrimSpace(req.SigningCertificateThumbprint) == "" ||
		req.XCoordinate < 0 || req.YCoordinate < 0 ||
		!req.IsPdfSignatureVisual || req.IncludeTimestamp || req.MultiSign ||
		req.FieldImage != nil {
		return model.ErrInvalidRequest
	}
	return nil
}
