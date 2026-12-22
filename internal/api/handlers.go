package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/mannulus-immortalis/irmsigner/internal/app"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

func (a *api) GetCerts(ctx *gin.Context) {
	certs, err := a.updateCertList()
	if err != nil {
		a.log.Err(err).Msg("ListHardwareCertificates failed")
		a.abortWithError(ctx, http.StatusInternalServerError, err)
		return
	}

	resp := make(model.CertificatesResponse, 0, len(certs))
	for _, c := range certs {
		item, ok := certificateItem(c, len(resp))
		if ok {
			resp = append(resp, item)
		}
	}

	ctx.JSON(http.StatusOK, resp)
}

func (a *api) GetSelectedCertificate(ctx *gin.Context) {
	issuedTo, flag, _ := strings.Cut(ctx.Query("issuedTo"), ":")
	if strings.TrimSpace(issuedTo) == "" {
		a.abortWithError(ctx, http.StatusBadRequest, model.ErrInvalidRequest)
		return
	}

	certs, err := a.updateCertList()
	if err != nil {
		a.log.Err(err).Msg("ListHardwareCertificates failed")
		a.abortWithError(ctx, http.StatusInternalServerError, err)
		return
	}

	id := 0
	for _, cert := range certs {
		item, ok := certificateItem(cert, id)
		if !ok {
			continue
		}
		if cert.IssuedTo == issuedTo {
			if flag == "true" {
				a.log.Info().
					Str("IssuedTo", cert.IssuedTo).
					Str("SerialNumber", cert.SerialNumber).
					Str("Thumbprint", cert.Thumbprint).
					Msg("Selected certificate")
			}
			ctx.JSON(http.StatusOK, item)
			return
		}
		id++
	}

	a.abortWithError(ctx, http.StatusNotFound, model.ErrCertNotFound)
}

func (a *api) SignBytes(ctx *gin.Context) {
	ctx.JSON(http.StatusNotImplemented, model.ErrorResponse{Error: "not implemented"})
}

func (a *api) XmlXadesSign(ctx *gin.Context) {
	ctx.JSON(http.StatusNotImplemented, model.ErrorResponse{Error: "not implemented"})
}

func certificateItem(cert *model.Certificate, id int) (model.CertificateItem, bool) {
	if cert == nil {
		return model.CertificateItem{}, false
	}

	item := model.CertificateItem{
		SerialNumber:               cert.SerialNumber,
		Id:                         id,
		IssuedTo:                   cert.IssuedTo,
		IdStatusa:                  666,
		BrojStatusa:                "OKToSign",
		Thumbprint:                 cert.Thumbprint,
		KvalifikovanostSertifikata: "Ovo je kvalifikovani sertifikat za elektronske potpise u skladu sa propisima Evropske unije.\r\nSertifikat i privatni kriptografski ključ su smešteni u sredstvu za formiranje kvalifikovanog elektronskog potpisa\r\n\r\n",
		OpisStatusa:                "Sertifikat je OK. Provera opoziva sertifikata će biti obavljena prilikom potpisivanja.",
	}
	if cert.X509Cert != nil {
		if cert.X509Cert.Subject.CommonName != "" {
			item.IssuedTo = cert.X509Cert.Subject.CommonName
		}
		item.IssuedBy = cert.X509Cert.Issuer.CommonName
		item.NotBefore = cert.X509Cert.NotBefore.Format("02/01/2006")
		item.NotAfter = cert.X509Cert.NotAfter.Format("02/01/2006")
		if len(cert.X509Cert.PolicyIdentifiers) > 0 {
			item.OID = "OID = " + cert.X509Cert.PolicyIdentifiers[0].String()
		}
	}

	return item, true
}

func (a *api) SignFile(ctx *gin.Context) {
	if a.cfg.LogRequests {
		body, _ := io.ReadAll(ctx.Request.Body)
		ctx.Request.Body = io.NopCloser(bytes.NewReader(body))
		reqFileName := fmt.Sprintf("irms-request-%s.json", time.Now().Format("2006-01-02-150405"))
		reqFile, err := os.Create(reqFileName)
		if err == nil {
			reqFile.Write(body)
			reqFile.Close()
			a.log.Info().Str("FileName", reqFileName).Msg("IRMS request logged")
		}
	}

	var req model.FieldSignRequest
	err := ctx.BindJSON(&req)
	if err != nil {
		a.log.Err(err).Msg("invalid SignFile request")
		a.abortWithError(ctx, http.StatusBadRequest, model.ErrInvalidRequest)
		return
	}
	if err := app.ValidateFieldSignRequest(req); err != nil {
		a.log.Err(err).Msg("unsupported or invalid SignFile request")
		a.abortWithError(ctx, http.StatusBadRequest, err)
		return
	}

	// get fresh list of certs
	certs, err := a.updateCertList()
	if err != nil {
		a.log.Err(err).Msg("ListHardwareCertificates failed")
		a.abortWithError(ctx, http.StatusInternalServerError, err)
		return
	}

	// find cert by thumbprint
	cert, err := a.useCase.SelectCertificateByThumbprint(certs, req.SigningCertificateThumbprint)
	if err != nil {
		a.log.Error().Str("Thumbprint", req.SigningCertificateThumbprint).Msg("Certificate not found")
		a.abortWithError(ctx, http.StatusBadRequest, model.ErrInvalidRequest)
		return
	}

	// request password from user
	pass := a.useCase.RequestPassword(cert)
	if pass == "" {
		a.log.Error().Str("Thumbprint", req.SigningCertificateThumbprint).Msg("Password is missing")
		a.abortWithError(ctx, http.StatusUnauthorized, model.ErrInvalidRequest)
		return
	}

	spinStop, err := a.useCase.StartSpinner()
	if err != nil {
		a.log.Err(err).Msg("Spinner start failed")
		a.abortWithError(ctx, http.StatusInternalServerError, err)
		return
	}
	defer func() {
		if spinStop != nil {
			spinStop()
		}
	}()

	// decode input data
	data, err := base64.StdEncoding.DecodeString(req.SigningFileStream)
	if err != nil {
		a.log.Err(err).Msg("Input data decoding failed")
		a.abortWithError(ctx, http.StatusBadRequest, err)
		return
	}
	req.SigningFileStream = "" // free mem

	// sign document
	data, err = a.useCase.SignFieldDocument(data, cert, pass, req)
	if err != nil {
		a.log.Err(err).Msg("Sign failed")
		a.abortWithError(ctx, http.StatusInternalServerError, err)
		return
	}

	// save local copy of signed document
	outputFile, err := os.Create(fmt.Sprintf("irms-signed-%s.pdf", time.Now().Format("2006-01-02-150405")))
	if err != nil {
		a.log.Err(err).Msg("Signed file save failed")
		a.abortWithError(ctx, http.StatusInternalServerError, err)
		return
	}
	outputFile.Write(data)
	outputFile.Close()

	a.log.Info().Str("Thumbprint", req.SigningCertificateThumbprint).Msg("Document signed")

	// return doc to portal
	str := base64.StdEncoding.EncodeToString(data)
	resp := model.FieldSignResponse{
		SignedFileStream: &str,
	}
	// dirty hack: by some mystical reason IRMS expects not a regular JSON response, but a JSON wrapped into another JSON
	respBytes, _ := json.Marshal(resp)
	ctx.JSON(http.StatusOK, string(respBytes))
	// /dirty hack
}
