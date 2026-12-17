package cryptoservice

import (
	"github.com/ThalesGroup/crypto11"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

// getSigner prepares hardware signer. Call tokenCtx.Close() when done.
func (c *cryptoservice) getSigner(cert *model.Certificate, password string) (crypto11.SignerDecrypter, *crypto11.Context, error) {
	if password == "" {
		return nil, nil, model.ErrPasswordRequired
	}

	slotId := int(cert.SlotId)
	tokenCtx, err := crypto11.Configure(&crypto11.Config{
		Path:       c.cfg.Pkcs11Lib,
		SlotNumber: &slotId,
		Pin:        password,
	})
	if err != nil {
		return nil, nil, err
	}

	signer, err := tokenCtx.FindRSAKeyPair(cert.ObjId, nil)
	if err != nil {
		tokenCtx.Close()
		return nil, nil, err
	}

	if signer == nil {
		tokenCtx.Close()
		return nil, nil, model.ErrNotFound
	}
	return signer, tokenCtx, err
}
