package cryptoservice

import (
	"bytes"

	"github.com/fogleman/gg"

	"github.com/mannulus-immortalis/irmsigner/internal/model"
)

func (c *cryptoservice) MakeIRMSStamp(text []string, x, y float64) (*model.StampImage, error) {
	signatureImage, err := gg.LoadImage(c.cfg.StampBg)
	if err != nil {
		return nil, err
	}
	dc := gg.NewContextForImage(signatureImage)
	return c.makeStamp(dc, text, x, y, 85, 62, 18, 14)
}

func (c *cryptoservice) GetDefaultStampPos() (x, y float64) {
	return 350.0, 50.0
}

func (c *cryptoservice) MakeCustomStamp(text []string, x, y float64) (*model.StampImage, error) {
	w, h := 370.0, 110.0
	lineStep, fontSize := 32.0, 28.0

	tmpdc := gg.NewContext(int(w), int(h))
	if err := tmpdc.LoadFontFace(c.cfg.Font, float64(fontSize)); err != nil {
		return nil, err
	}
	max := w
	for _, t := range text {
		nw, _ := tmpdc.MeasureString(t)
		if nw > max {
			max = nw
		}
	}
	d := max - w + 20
	w += d
	x -= d / 2

	dc := gg.NewContext(int(w), int(h))
	dc.SetRGB(0.8, 1, 0.8)
	dc.DrawRoundedRectangle(1, 1, w-2, h-2, 15)
	dc.Fill()
	return c.makeStamp(dc, text, x, y, 10, 10, lineStep, fontSize)
}

func (c *cryptoservice) makeStamp(dc *gg.Context, text []string, x, y, textX, textY, lineStep, fontSize float64) (*model.StampImage, error) {
	dc.SetRGB(0, 0, 0)

	if err := dc.LoadFontFace(c.cfg.Font, float64(fontSize)); err != nil {
		return nil, err
	}

	for _, s := range text {
		dc.DrawStringAnchored(s, textX, textY, 0, 1)
		textY += lineStep
	}

	var imgWriter bytes.Buffer
	err := dc.EncodePNG(&imgWriter)
	if err != nil {
		return nil, err
	}

	stamp := model.StampImage{
		Image:       imgWriter.Bytes(),
		LowerLeftX:  x,
		LowerLeftY:  y,
		UpperRightX: x + float64(dc.Width())/2,
		UpperRightY: y + float64(dc.Height())/2,
	}
	return &stamp, nil
}
