package cryptoservice

import (
	"crypto/sha1"
	"crypto/x509"
	"fmt"

	"github.com/miekg/pkcs11"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

const KeyUsageContentCommitment = 1

// ListHardwareCertificates lists all available certificates.
func (c *cryptoservice) ListHardwareCertificates() ([]*model.Certificate, error) {
	p := pkcs11.New(c.cfg.Pkcs11Lib)
	if p == nil {
		return nil, fmt.Errorf("failed to load PKCS11 library: %s", c.cfg.Pkcs11Lib)
	}
	err := p.Initialize()
	if err != nil {
		return nil, err
	}
	defer func() {
		p.Finalize()
		p.Destroy()
	}()

	slots, err := p.GetSlotList(true)
	if err != nil {
		return nil, err
	}

	certList := make([]*model.Certificate, 0)
	for _, slotId := range slots {
		session, err := p.OpenSession(slotId, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
		if err != nil {
			return nil, err
		}

		err = p.FindObjectsInit(session, []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_CERTIFICATE),
		})
		if err != nil {
			return nil, err
		}

		objects, _, err := p.FindObjects(session, 20)
		if err != nil {
			return nil, err
		}
		if objects == nil {
			break
		}

		for _, object := range objects {
			attrs, err := p.GetAttributeValue(session, object, []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
				pkcs11.NewAttribute(pkcs11.CKA_SERIAL_NUMBER, nil),
				pkcs11.NewAttribute(pkcs11.CKA_VALUE, nil),
			})
			if err != nil {
				continue
			}

			isCC := false
			cert := model.Certificate{SlotId: slotId}
			for i := range attrs {
				switch attrs[i].Type {
				case pkcs11.CKA_ID:
					cert.ObjId = attrs[i].Value
				case pkcs11.CKA_SERIAL_NUMBER:
					cert.SerialNumber = fmt.Sprintf("%X", attrs[i].Value)
				case pkcs11.CKA_VALUE:
					certInfo, err := x509.ParseCertificate(attrs[i].Value)
					if err != nil {
						return nil, err
					}

					keyUsage := int(certInfo.KeyUsage)
					ccMask := 1 << KeyUsageContentCommitment
					isCC = keyUsage&ccMask > 0

					cert.X509Cert = certInfo
					cert.Thumbprint = fmt.Sprintf("%X", sha1.Sum(attrs[i].Value))
					cert.IssuedTo = certInfo.Subject.CommonName
					cert.ValidTill = certInfo.NotAfter
				}
			}
			if isCC {
				certList = append(certList, &cert)
			}
		}
		err = p.FindObjectsFinal(session)
		if err != nil {
			return nil, err
		}
		p.CloseSession(session)
	}
	return certList, nil
}
