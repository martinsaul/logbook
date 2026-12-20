// Package images ingests uploads: every image is fully decoded and re-encoded,
// which drops EXIF/GPS and any smuggled payload, then resized into renditions.
package images

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"os"
	"path/filepath"

	_ "golang.org/x/image/webp"
	_ "image/gif" // decode only; GIFs are flattened to their first frame

	xdraw "golang.org/x/image/draw"
)

const (
	MaxBytes  = 20 << 20 // upload cap
	MaxPixels = 50_000_000
	jpegQ     = 82
)

// Widths are the rendition sizes; the largest that fits is also the default src.
var Widths = []int{480, 960, 1600}

var ErrUnsupported = errors.New("unsupported or corrupt image")

type Result struct {
	ID     string // content hash of the original bytes (first 32 hex chars)
	Ext    string // "jpg" or "png"
	Width  int    // of the largest rendition
	Height int
	Sizes  []int // rendition widths actually produced
}

// Src returns the URL for a rendition width (0 = largest).
func (r Result) Src(w int) string {
	if w == 0 {
		w = r.Sizes[len(r.Sizes)-1]
	}
	return fmt.Sprintf("/img/%s-%d.%s", r.ID, w, r.Ext)
}

// Ingest reads one upload and writes its renditions into dir.
func Ingest(r io.Reader, dir string) (Result, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return Result{}, err
	}
	if len(raw) > MaxBytes {
		return Result{}, fmt.Errorf("image larger than %d MiB", MaxBytes>>20)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return Result{}, ErrUnsupported
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > MaxPixels {
		return Result{}, fmt.Errorf("image dimensions %dx%d not allowed", cfg.Width, cfg.Height)
	}
	src, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return Result{}, ErrUnsupported
	}

	sum := sha256.Sum256(raw)
	res := Result{ID: hex.EncodeToString(sum[:16]), Ext: "jpg"}
	// Screenshots and graphics stay lossless; photos become JPEG.
	if format == "png" || format == "gif" || hasAlpha(src) {
		res.Ext = "png"
	}

	b := src.Bounds()
	for _, w := range Widths {
		last := w >= b.Dx() || w == Widths[len(Widths)-1]
		if w > b.Dx() {
			w = b.Dx() // never upscale; the native width is the largest rendition
		}
		h := b.Dy() * w / b.Dx()
		if h < 1 {
			h = 1
		}
		dst := image.NewRGBA(image.Rect(0, 0, w, h))
		if res.Ext == "jpg" {
			draw.Draw(dst, dst.Bounds(), image.White, image.Point{}, draw.Src)
		}
		xdraw.CatmullRom.Scale(dst, dst.Bounds(), src, b, xdraw.Over, nil)
		if err := writeFile(filepath.Join(dir, fmt.Sprintf("%s-%d.%s", res.ID, w, res.Ext)), dst, res.Ext); err != nil {
			return Result{}, err
		}
		res.Sizes = append(res.Sizes, w)
		res.Width, res.Height = w, h
		if last {
			break
		}
	}
	return res, nil
}

func writeFile(path string, img image.Image, ext string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".up-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if ext == "png" {
		err = (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(tmp, img)
	} else {
		err = jpeg.Encode(tmp, img, &jpeg.Options{Quality: jpegQ})
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func hasAlpha(img image.Image) bool {
	if o, ok := img.(interface{ Opaque() bool }); ok {
		return !o.Opaque()
	}
	return true
}
