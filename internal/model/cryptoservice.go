package model

import (
	"crypto/x509"
	"time"

	"github.com/digitorus/pdfsign/sign"
)

type Certificate struct {
	SerialNumber string
	Thumbprint   string
	IssuedTo     string
	ValidTill    time.Time
	X509Cert     *x509.Certificate
	SlotId       uint
	ObjId        []byte
}

type StampImage struct {
	Image       []byte
	LowerLeftX  float64
	LowerLeftY  float64
	UpperRightX float64
	UpperRightY float64
}

type SignatureInfo sign.SignDataSignatureInfo
