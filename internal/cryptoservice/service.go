package cryptoservice

import (
	"bytes"
	"crypto"
	"time"

	"github.com/digitorus/pdf"

	"github.com/mannulus-immortalis/irmsigner/internal/app"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
	"github.com/mannulus-immortalis/irmsigner/internal/sign"
)

type cryptoservice struct {
	cfg *model.Config
}

var _ app.CryptoPort = (*cryptoservice)(nil)

func New(cfg *model.Config) (*cryptoservice, error) {
	return &cryptoservice{cfg: cfg}, nil
}

func (c *cryptoservice) SignPDF(data []byte, stamp *model.StampImage, signInfo *model.SignatureInfo, cert *model.Certificate, password string) ([]byte, error) {
	signer, tokenCtx, err := c.getSigner(cert, password)
	if err != nil {
		return nil, err
	}
	defer tokenCtx.Close()

	bytesReader := bytes.NewReader(data)
	pdfReader, err := pdf.NewReader(bytesReader, int64(len(data)))
	if err != nil {
		return nil, err
	}

	var bytesWriter bytes.Buffer
	signInfo.Date = time.Now().Local()

	err = sign.Sign(bytesReader, &bytesWriter, pdfReader, int64(len(data)), sign.SignData{
		Signature: sign.SignDataSignature{
			Info:       sign.SignDataSignatureInfo(*signInfo),
			CertType:   sign.ApprovalSignature,
			DocMDPPerm: sign.AllowFillingExistingFormFieldsAndSignaturesPerms,
		},
		Appearance: sign.Appearance{
			Visible:          true,
			LowerLeftX:       stamp.LowerLeftX,
			LowerLeftY:       stamp.LowerLeftY,
			UpperRightX:      stamp.UpperRightX,
			UpperRightY:      stamp.UpperRightY,
			Image:            stamp.Image,
			ImageAsWatermark: false,
		},
		Signer:          signer,
		DigestAlgorithm: crypto.SHA256,
		Certificate:     cert.X509Cert,
	})
	if err != nil {
		return nil, err
	}

	return bytesWriter.Bytes(), nil
}
