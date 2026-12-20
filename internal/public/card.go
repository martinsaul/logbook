package public

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"image/png"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"
)

// customCard is an operator-supplied default social card (Config.CardFile),
// served at /og-card.png in place of the built-in static/og-default.png.
type customCard struct {
	data          []byte
	width, height int
	url           string // path with a content-hash query, for long caching
}

// loadCard reads a PNG card. Any problem is logged and the built-in card is
// used instead: a bad card must not take the site down.
func loadCard(path string) *customCard {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("default social card unreadable; using the built-in one", "file", path, "err", err)
		return nil
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		slog.Warn("default social card is not a PNG; using the built-in one", "file", path, "err", err)
		return nil
	}
	sum := sha256.Sum256(b)
	return &customCard{data: b, width: cfg.Width, height: cfg.Height, url: "/og-card.png?v=" + hex.EncodeToString(sum[:4])}
}

func (c *customCard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int((365*24*time.Hour).Seconds())))
	w.Write(c.data)
}
