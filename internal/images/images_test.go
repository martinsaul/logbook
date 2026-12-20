package images

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIngestJPEGStripsAndResizes(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 2000, 1000))
	for x := 0; x < 2000; x++ {
		img.Set(x, x%1000, color.RGBA{200, 50, 10, 255})
	}
	var buf bytes.Buffer
	jpeg.Encode(&buf, img, nil)
	// Splice a fake APP1/EXIF segment with a GPS-looking marker after SOI.
	raw := buf.Bytes()
	exif := append([]byte{0xFF, 0xE1, 0x00, 0x10}, []byte("Exif\x00\x00GPSLAT!")...)
	withExif := append(append(append([]byte{}, raw[:2]...), exif...), raw[2:]...)

	dir := t.TempDir()
	res, err := Ingest(bytes.NewReader(withExif), dir)
	if err != nil {
		t.Fatal(err)
	}
	if res.Ext != "jpg" || len(res.Sizes) != 3 || res.Width != 1600 || res.Height != 800 {
		t.Fatalf("unexpected result %+v", res)
	}
	files, _ := filepath.Glob(filepath.Join(dir, res.ID+"-*"))
	if len(files) != 3 {
		t.Fatalf("want 3 renditions, got %v", files)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if bytes.Contains(b, []byte("GPSLAT")) || bytes.Contains(b, []byte("Exif")) {
			t.Fatalf("%s kept metadata", f)
		}
	}
	if !strings.HasPrefix(res.Src(0), "/img/") || !strings.HasSuffix(res.Src(0), "-1600.jpg") {
		t.Fatalf("src %s", res.Src(0))
	}
}

func TestIngestSmallImageSingleRendition(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 300, 200))
	var buf bytes.Buffer
	jpeg.Encode(&buf, img, nil)
	res, err := Ingest(&buf, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Sizes) != 1 || res.Sizes[0] != 300 {
		t.Fatalf("sizes %v", res.Sizes)
	}
}

func TestIngestRejectsGarbageAndSVG(t *testing.T) {
	for _, in := range []string{"not an image", `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`} {
		if _, err := Ingest(strings.NewReader(in), t.TempDir()); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}

func TestIngestRenditionLadder(t *testing.T) {
	for _, c := range []struct {
		w    int
		want []int
	}{{300, []int{300}}, {480, []int{480}}, {640, []int{480, 640}}, {960, []int{480, 960}}, {1200, []int{480, 960, 1200}}, {3000, []int{480, 960, 1600}}} {
		var buf bytes.Buffer
		jpeg.Encode(&buf, image.NewRGBA(image.Rect(0, 0, c.w, 100)), nil)
		res, err := Ingest(&buf, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(res.Sizes) != fmt.Sprint(c.want) {
			t.Errorf("width %d: sizes %v, want %v", c.w, res.Sizes, c.want)
		}
	}
}
