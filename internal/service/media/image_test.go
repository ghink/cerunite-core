package media

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// quadrantColours 按阅读顺序列出定向测试数据所显示的颜色
var quadrantColours = [4]color.NRGBA{
	{R: 220, G: 30, B: 30, A: 255},
	{R: 30, G: 200, B: 30, A: 255},
	{R: 30, G: 30, B: 220, A: 255},
	{R: 230, G: 220, B: 30, A: 255},
}

// imageFixture 对测试数据头像图像进行编码
func imageFixture(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 1400, 800))
	img.Set(700, 400, color.NRGBA{R: 200, A: 255})
	var b bytes.Buffer
	if e := png.Encode(&b, img); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}

// TestNormaliseStripsDataAndBoundsDimensions 验证、标准化、处理数据并限定尺寸
func TestNormaliseStripsDataAndBoundsDimensions(t *testing.T) {
	raw := append(imageFixture(t), []byte("EXIF-private-location")...)
	out, e := Normalise(raw)
	if e != nil {
		t.Fatal(e)
	}
	c, format, e := image.DecodeConfig(bytes.NewReader(out))
	if e != nil || format != "png" || c.Width != 512 || c.Height != 512 || bytes.Contains(out, []byte("private-location")) {
		t.Fatal("normalisation failed")
	}
	for _, bad := range [][]byte{nil, []byte("<svg onload='alert(1)'/>"), make([]byte, MaxUpload+1), raw[:30]} {
		if _, e := Normalise(bad); e == nil {
			t.Fatal("bad image accepted")
		}
	}
	oversized := imageFixture(t)
	binary.BigEndian.PutUint32(oversized[16:20], 100000)
	if _, e := Normalise(oversized); e == nil {
		t.Fatal("oversized image accepted")
	}
}

// orientationFixture 读取存储的图片，该图片的显示形式为象限参考
func orientationFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("testdata", name))
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// assertQuadrantReference 验证一个标准化的头像时会显示直立的象限参考
func assertQuadrantReference(t *testing.T, out []byte) {
	t.Helper()
	img, e := png.Decode(bytes.NewReader(out))
	if e != nil || img.Bounds().Dx() != 32 || img.Bounds().Dy() != 32 {
		t.Fatalf("unexpected normalised avatar: %v", e)
	}
	for index, want := range quadrantColours {
		x, y := 8+16*(index%2), 8+16*(index/2)
		got := color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA)
		distance := max(int(got.R)-int(want.R), int(want.R)-int(got.R), int(got.G)-int(want.G),
			int(want.G)-int(got.G), int(got.B)-int(want.B), int(want.B)-int(got.B))
		if distance > 24 {
			t.Fatalf("quadrant %d shows %v instead of %v", index, got, want)
		}
	}
}

// TestNormaliseAppliesStoredOrientation 验证每个方向值是否能生成显示的图像
func TestNormaliseAppliesStoredOrientation(t *testing.T) {
	type fixture struct {
		name, format string
		orientation  int
	}
	fixtures := []fixture{{"orientation-6.webp", "webp", 6}, {"orientation-8.png", "png", 8}}
	for value := 1; value <= 8; value++ {
		fixtures = append(fixtures, fixture{fmt.Sprintf("orientation-%d.jpg", value), "jpeg", value})
	}

	for _, item := range fixtures {
		t.Run(item.name, func(t *testing.T) {
			raw := orientationFixture(t, item.name)
			if got := storedOrientation(raw, item.format); got != item.orientation {
				t.Fatalf("fixture records orientation %d instead of %d", got, item.orientation)
			}
			out, e := Normalise(raw)
			if e != nil {
				t.Fatal(e)
			}
			assertQuadrantReference(t, out)
			if bytes.Contains(out, []byte("eXIf")) || bytes.Contains(out, exifPrefix) {
				t.Fatal("normalised avatar retains metadata")
			}
		})
	}
}

// displayedPicture 根据 EXIF 中的行和列定义，将存储的图片翻转过来
func displayedPicture(stored *image.NRGBA, orientation int) *image.NRGBA {
	w, h := stored.Bounds().Dx(), stored.Bounds().Dy()
	shown := image.NewNRGBA(image.Rect(0, 0, w, h))
	if orientation >= 5 {
		shown = image.NewNRGBA(image.Rect(0, 0, h, w))
	}
	for y := range h {
		for x := range w {
			target := [8]image.Point{
				{x, y}, {w - 1 - x, y}, {w - 1 - x, h - 1 - y}, {x, h - 1 - y},
				{y, x}, {h - 1 - y, x}, {h - 1 - y, w - 1 - x}, {y, w - 1 - x},
			}[orientation-1]
			shown.SetNRGBA(target.X, target.Y, stored.NRGBAAt(x, y))
		}
	}
	return shown
}

// TestSquareAvatarCropsTheDisplayedCentre 验证奇数边距在裁剪前调整图片后是否匹配
func TestSquareAvatarCropsTheDisplayedCentre(t *testing.T) {
	for _, size := range []image.Point{{7, 4}, {4, 7}, {6, 3}, {3, 6}, {5, 5}} {
		stored := image.NewNRGBA(image.Rectangle{Max: size})
		for index := range size.X * size.Y {
			stored.SetNRGBA(index%size.X, index/size.X, color.NRGBA{R: uint8(index), G: uint8(7 * index), B: 90, A: 255})
		}

		for orientation := 1; orientation <= 8; orientation++ {
			want := squareAvatar(displayedPicture(stored, orientation), uprightOrientation)
			got := squareAvatar(stored, orientation)
			if got.Bounds() != want.Bounds() || !bytes.Equal(got.Pix, want.Pix) {
				t.Fatalf("orientation %d of %v crops a different square", orientation, size)
			}
		}
	}
}

// tiffBlock 构建一个 TIFF 块，该块包含一个目录条目和一个声明的条目计数
func tiffBlock(order binary.AppendByteOrder, offset uint32, entries, tag, kind uint16, count uint32, value uint16) []byte {
	block := []byte("II*\x00")
	if order == binary.BigEndian {
		block = []byte("MM\x00*")
	}
	block = order.AppendUint32(block, offset)
	block = order.AppendUint16(block, entries)
	block = order.AppendUint16(block, tag)
	block = order.AppendUint16(block, kind)
	block = order.AppendUint32(block, count)
	block = order.AppendUint16(block, value)
	return order.AppendUint32(append(block, 0, 0), 0)
}

// TestStoredOrientationReadsBothByteOrdersAndContainers 验证已接受的元数据布局
func TestStoredOrientationReadsBothByteOrdersAndContainers(t *testing.T) {
	for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
		if got := tiffOrientation(tiffBlock(order, 8, 1, orientationTag, 3, 1, 7)); got != 7 {
			t.Fatalf("%v block read as %d", order, got)
		}
	}
	block := tiffBlock(binary.BigEndian, 8, 1, orientationTag, 3, 1, 5)

	// 接受某些编码器在 WebP 文件中重复使用的 JPEG 前缀
	payload := append(append([]byte{}, exifPrefix...), block...)
	webp := append([]byte("RIFF\x00\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00"), 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	webp = binary.LittleEndian.AppendUint32(append(webp, "EXIF"...), uint32(len(payload)))
	if got := storedOrientation(append(webp, payload...), "webp"); got != 5 {
		t.Fatalf("prefixed WebP block read as %d", got)
	}

	// 跳过无关的 JPEG 片段，并在 EXIF 片段之前填充字节
	jpeg := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 'J', 'F', 0xFF, 0xFF, 0xE1}
	jpeg = binary.BigEndian.AppendUint16(jpeg, uint16(2+len(payload)))
	if got := storedOrientation(append(jpeg, payload...), "jpeg"); got != 5 {
		t.Fatalf("JPEG block read as %d", got)
	}
	if got := storedOrientation(append(jpeg, payload...), "gif"); got != uprightOrientation {
		t.Fatalf("unsupported container read as %d", got)
	}
}

// TestStoredOrientationBoundsMalformedMetadata 验证受损的元数据，确保图片保持原样
func TestStoredOrientationBoundsMalformedMetadata(t *testing.T) {
	little := binary.LittleEndian
	valid := tiffBlock(little, 8, 1, orientationTag, 3, 1, 6)
	blocks := map[string][]byte{
		"empty":                nil,
		"short header":         valid[:7],
		"unknown byte order":   append([]byte("XX"), valid[2:]...),
		"wrong magic":          append([]byte("II+\x00"), valid[4:]...),
		"directory beyond end": tiffBlock(little, 0xFFFFFFFF, 1, orientationTag, 3, 1, 6),
		"directory at end":     tiffBlock(little, 25, 1, orientationTag, 3, 1, 6),
		"truncated entry":      valid[:19],
		"excessive entries":    tiffBlock(little, 8, 0xFFFF, 0x0100, 3, 1, 6),
		"no entries":           tiffBlock(little, 8, 0, orientationTag, 3, 1, 6),
		"long value":           tiffBlock(little, 8, 1, orientationTag, 4, 1, 6),
		"repeated value":       tiffBlock(little, 8, 1, orientationTag, 3, 2, 6),
		"zero value":           tiffBlock(little, 8, 1, orientationTag, 3, 1, 0),
		"value out of range":   tiffBlock(little, 8, 1, orientationTag, 3, 1, 9),
	}

	// 将每个损坏的块视为垂直放置的图片进行存储
	for name, block := range blocks {
		if got := tiffOrientation(block); got != uprightOrientation {
			t.Fatalf("%s read as orientation %d", name, got)
		}
	}

	// 拒绝长度超过当前可用字节数的容器
	containers := map[string][]byte{
		"jpeg": {0xFF, 0xD8, 0xFF, 0xE1, 0xFF, 0xFF, 'E', 'x', 'i', 'f', 0, 0},
		// cspell:disable-next-line
		"png":  append([]byte("\x89PNG\r\n\x1a\n\xff\xff\xff\xffeXIf"), valid...),
		"webp": append([]byte("RIFF\x00\x00\x00\x00WEBPVP8X\x01\x00\x00\x00\x08\x00EXIF\xff\xff\xff\xff"), valid...),
	}
	for format, raw := range containers {
		if got := storedOrientation(raw, format); got != uprightOrientation {
			t.Fatalf("oversized %s length read as orientation %d", format, got)
		}
	}
}

// TestNormaliseToleratesDamagedOrientationMetadata 验证截断且未提前通知的元数据，绝不会显示图片
func TestNormaliseToleratesDamagedOrientationMetadata(t *testing.T) {
	for name, format := range map[string]string{"orientation-6.jpg": "jpeg", "orientation-8.png": "png", "orientation-6.webp": "webp"} {
		raw := orientationFixture(t, name)
		for length := range raw {
			if got := storedOrientation(raw[:length], format); got < 1 || got > 8 {
				t.Fatalf("%s truncated to %d bytes read as orientation %d", name, length, got)
			}
		}
	}

	// 当记录的值超出定义的范围时，保持存储的布局不变
	raw := orientationFixture(t, "orientation-6.jpg")
	raw[bytes.Index(raw, []byte("MM\x00*"))+19] = 9
	out, e := Normalise(raw)
	if e != nil || storedOrientation(raw, "jpeg") != uprightOrientation {
		t.Fatalf("out-of-range orientation was not ignored: %v", e)
	}
	img, e := png.Decode(bytes.NewReader(out))
	if e != nil {
		t.Fatal(e)
	}
	corner := color.NRGBAModel.Convert(img.At(8, 8)).(color.NRGBA)
	if corner.G < 150 || corner.R > 80 {
		t.Fatalf("stored layout was turned: %v", corner)
	}

	// 忽略扩展标头未宣布的 WebP 块
	raw = orientationFixture(t, "orientation-6.webp")
	raw[20] &^= 0x08
	if got := storedOrientation(raw, "webp"); got != uprightOrientation {
		t.Fatalf("unannounced WebP metadata read as orientation %d", got)
	}
}

// TestLocalStorageConfinementAndNoOverwrite 验证本地存储的权限限制，确保无法被覆盖
func TestLocalStorageConfinementAndNoOverwrite(t *testing.T) {
	dir := t.TempDir()
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	l := &local{root: root}

	// 为每次后续操作存储一个对象，并重新打开根目录
	id := security.UID()
	key := data.StrConcat(id, "/", security.UID(), ".png")
	if e = l.Create(context.Background(), key, []byte("image")); e != nil {
		t.Fatal(e)
	}
	open := func() *local {
		t.Helper()
		r, e := os.OpenRoot(dir)
		if e != nil {
			t.Fatal(e)
		}
		return &local{root: r}
	}

	// 拒绝在头像布局之外进行覆盖和更改密钥操作
	if open().Create(context.Background(), key, []byte("overwrite")) == nil {
		t.Fatal("existing object overwritten")
	}
	if raw, e := open().Read(key); e != nil || string(raw) != "image" {
		t.Fatal("stored image unavailable", e)
	}
	for _, bad := range []string{"../../secret", data.StrConcat(id, "/../../secret"), data.StrConcat(id, "/avatar.svg")} {
		if open().Create(context.Background(), bad, []byte("x")) == nil {
			t.Fatal("unsafe key accepted")
		}
	}

	// 拒绝一个将目录结构保留在根目录的符号链接
	outside := t.TempDir()
	symlinkID := security.UID()
	if e = os.Symlink(outside, filepath.Join(dir, symlinkID)); e != nil {
		t.Fatal(e)
	}
	if open().Create(context.Background(), data.StrConcat(symlinkID, "/", security.UID(), ".png"), []byte("escape")) == nil {
		t.Fatal("symlink escaped root")
	}

	// 删除对象两次
	if e = open().Delete(context.Background(), key); e != nil {
		t.Fatal(e)
	}
	if e = open().Delete(context.Background(), key); e != nil {
		t.Fatal("deletion must be idempotent")
	}
}
