package api

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog"

	"github.com/mannulus-immortalis/irmsigner/internal/app"
	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

type api struct {
	log       *zerolog.Logger
	cfg       *model.Config
	r         *gin.Engine
	srv       *http.Server
	useCase   *app.UseCase
	updLock   sync.Mutex
	ctx       context.Context
	ctxCancel func()
}

func New(log *zerolog.Logger, cfg *model.Config, useCase *app.UseCase) *api {
	ctx, cancel := context.WithCancel(context.Background())
	a := api{
		log:       log,
		cfg:       cfg,
		r:         gin.New(),
		useCase:   useCase,
		ctx:       ctx,
		ctxCancel: cancel,
	}

	a.setupRoutes()
	return &a
}

func (a *api) Run(addr string) error {
	a.srv = &http.Server{
		Addr:    addr,
		Handler: a.r,
	}

	a.listenUSBEvents()

	_, _ = a.updateCertList()

	if err := a.useCase.RegisterFileDropHandler(); err != nil {
		return err
	}

	return a.srv.ListenAndServe()
}

func (a *api) Close() {
	a.ctxCancel()
	if a.srv == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.srv.Shutdown(ctx); err != nil {
		a.log.Err(err).Msg("HTTP server shutdown failed")
		if closeErr := a.srv.Close(); closeErr != nil {
			a.log.Err(closeErr).Msg("HTTP server close failed")
		}
	}
}

func (a *api) setupRoutes() {
	a.r.Use(gin.Recovery())
	a.r.Use(corsMiddleware())

	a.r.GET("/api/certificates", a.GetCerts)
	a.r.GET("/api/selectedCertificate", a.GetSelectedCertificate)
	a.r.POST("/api/fieldSign", a.SignFile)
	a.r.POST("/api/pdfsign", a.SignFile)
	a.r.POST("/api/SignBytes", a.SignBytes)
	a.r.POST("/api/XmlXadesSign", a.XmlXadesSign)
}

// request cert list and show it in UI
func (a *api) updateCertList() ([]*model.Certificate, error) {
	a.updLock.Lock()
	defer a.updLock.Unlock()

	certs, err := a.useCase.RefreshCertificates()
	if err != nil {
		return nil, err
	}

	return certs, nil
}

func (a *api) abortWithError(ctx *gin.Context, code int, err error) {
	e := model.ErrorResponse{Error: err.Error()}
	ctx.AbortWithStatusJSON(code, e)
}

func corsMiddleware() gin.HandlerFunc {
	return cors.New(cors.Config{
		AllowOrigins: []string{"*"},
		AllowMethods: []string{"GET", "POST", "PATCH", "DELETE"},
		AllowHeaders: []string{
			"Origin",
			"Content-Type",
			"Content-Length",
			"Accept-Encoding",
			"X-CSRF-Token",
			"Authorization",
			"ResponseType",
			"accept",
			"origin",
			"Cache-Control",
			"X-Requested-With",
		},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
	})
}
