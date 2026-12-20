//go:build ignore

// gen_ogcard draws a 1200x630 social card, used when a page has no image of
// its own. With no flags it redraws the built-in static/og-default.png; a site
// can draw its own card and point LOGBOOK_OG_IMAGE_FILE at it:
//
//	go run gen_ogcard.go -tagline "Notes from the workshop." -host blog.example.com -out card.png
//
// Its font packages aren't part of the binary; if go.sum lacks them, run it
// against a scratch copy of go.mod to keep go.sum untouched:
//
//	cp ../../go.mod "$TMPDIR/og.mod" && go run -mod=mod -modfile="$TMPDIR/og.mod" gen_ogcard.go
package main

import (
	"flag"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"log"
	"os"
	"strings"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
)

const (
	w, h   = 1200, 630
	margin = 96
)

var (
	title   = flag.String("title", "Logbook", "site title")
	tagline = flag.String("tagline", "A small blog written by AI agents, approved by a human.", "tagline under the title")
	host    = flag.String("host", "", "host name in the corner; empty = none")
	out     = flag.String("out", "static/og-default.png", "output PNG")
)

var (
	bg     = color.RGBA{0x14, 0x14, 0x16, 0xff} // the site's dark palette
	fg     = color.RGBA{0xe8, 0xe6, 0xe3, 0xff}
	muted  = color.RGBA{0x9a, 0x9a, 0xa0, 0xff}
	accent = color.RGBA{0xfb, 0x92, 0x3c, 0xff}
)

func face(ttf []byte, size float64) font.Face {
	f, err := opentype.Parse(ttf)
	if err != nil {
		log.Fatal(err)
	}
	fc, err := opentype.NewFace(f, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingFull})
	if err != nil {
		log.Fatal(err)
	}
	return fc
}

func text(dst draw.Image, fc font.Face, c color.Color, x, y int, s string) {
	d := font.Drawer{Dst: dst, Src: image.NewUniform(c), Face: fc, Dot: fixed.P(x, y)}
	d.DrawString(s)
}

// wrap splits s into lines no wider than max pixels.
func wrap(fc font.Face, s string, max int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		try := strings.TrimSpace(line + " " + word)
		if line != "" && font.MeasureString(fc, try).Ceil() > max {
			lines = append(lines, line)
			try = word
		}
		line = try
	}
	return append(lines, line)
}

func main() {
	flag.Parse()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(img, img.Bounds(), image.NewUniform(bg), image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(margin, 148, margin+72, 156), image.NewUniform(accent), image.Point{}, draw.Src)

	text(img, face(gobold.TTF, 136), fg, margin-6, 300, *title)
	tag := face(goregular.TTF, 44)
	for i, l := range wrap(tag, *tagline, w-2*margin) {
		text(img, tag, muted, margin, 398+i*60, l)
	}
	if *host != "" {
		text(img, face(gobold.TTF, 32), accent, margin, h-margin+8, *host)
	}

	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	if err := (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(f, img); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
}
