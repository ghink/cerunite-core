package media

import (
	"bytes"
	"encoding/binary"
	"image"

	"golang.org/x/image/draw"
)

// avatarSide 限制标准化头像的宽度和高度（单位：像素）
const avatarSide = 512

// orientationTag 标识 TIFF 图像目录中的方向条目
const orientationTag = 0x0112

// uprightOrientation 检查存储的图片的显示方向值是否与其实际显示方向一致
const uprightOrientation = 1

// exifPrefix 在 JPEG 应用段中引入 TIFF 块
var exifPrefix = []byte("Exif\x00\x00")

// placement 描述存储的像素如何映射到显示的图像上
type placement struct {
	transposed bool
	mirrorX    bool
	mirrorY    bool
}

// placementFor 将方向值转换为其对应的像素映射值
func placementFor(orientation int) placement {
	return placement{
		transposed: orientation >= 5 && orientation <= 8,
		mirrorX:    orientation == 2 || orientation == 3 || orientation == 7 || orientation == 8,
		mirrorY:    orientation == 3 || orientation == 4 || orientation == 6 || orientation == 7,
	}
}

// storedOrientation 读取支持的图像容器中记录的朝向信息
func storedOrientation(raw []byte, format string) int {
	switch format {
	case "jpeg":
		return tiffOrientation(jpegExif(raw))
	case "png":
		return tiffOrientation(pngExif(raw))
	case "webp":
		return tiffOrientation(webpExif(raw))
	}
	return uprightOrientation
}

// jpegExif 返回扫描数据之前第一个 EXIF 段中的 TIFF 块
func jpegExif(raw []byte) []byte {
	for position := 2; position+4 <= len(raw); {
		marker := raw[position+1]
		if raw[position] != 0xFF || marker == 0xDA || marker == 0xD9 {
			return nil
		}
		if marker == 0xFF {
			position++
			continue
		}

		// 根据存在的字节来限定该段内容
		size := int(binary.BigEndian.Uint16(raw[position+2:]))
		if size < 2 || position+2+size > len(raw) {
			return nil
		}
		segment := raw[position+4 : position+2+size]
		if marker == 0xE1 && bytes.HasPrefix(segment, exifPrefix) {
			return segment[len(exifPrefix):]
		}
		position += 2 + size
	}
	return nil
}

// pngExif 返回位于结束块之前的第一个 eXIf 块中的 TIFF 文件块
func pngExif(raw []byte) []byte {
	for position := 8; position+12 <= len(raw); {
		size := binary.BigEndian.Uint32(raw[position:])
		if uint64(size) > uint64(len(raw)-position-12) {
			return nil
		}
		chunk := raw[position+8 : position+8+int(size)]

		switch string(raw[position+4 : position+8]) {
		case "eXIf":
			return chunk
		case "IEND":
			return nil
		}
		position += 12 + int(size)
	}
	return nil
}

// webpExif 返回由扩展 WebP 标头宣布的 EXIF 数据块中的 TIFF 块
func webpExif(raw []byte) []byte {
	announced := false
	for position := 12; position+8 <= len(raw); {
		size := binary.LittleEndian.Uint32(raw[position+4:])
		if uint64(size) > uint64(len(raw)-position-8) {
			return nil
		}
		chunk := raw[position+8 : position+8+int(size)]

		switch kind := string(raw[position : position+4]); {
		case kind == "VP8X" && len(chunk) > 0:
			announced = chunk[0]&0x08 != 0
		case kind == "EXIF" && announced:
			return bytes.TrimPrefix(chunk, exifPrefix)
		}
		position += 8 + int(size) + int(size&1)
	}
	return nil
}

// tiffByteOrder 解决字节序问题并验证 TIFF 块的标头
func tiffByteOrder(block []byte) binary.ByteOrder {
	if len(block) < 8 {
		return nil
	}
	var order binary.ByteOrder
	switch string(block[:2]) {
	case "II":
		order = binary.LittleEndian
	case "MM":
		order = binary.BigEndian
	default:
		return nil
	}
	if order.Uint16(block[2:]) != 42 {
		return nil
	}
	return order
}

// tiffOrientation 从 TIFF 块的第一个目录中读取有效的方向信息
func tiffOrientation(block []byte) int {
	order := tiffByteOrder(block)
	if order == nil {
		return uprightOrientation
	}
	offset := uint64(order.Uint32(block[4:]))
	if offset+2 > uint64(len(block)) {
		return uprightOrientation
	}
	entries := int(order.Uint16(block[offset:]))
	directory := block[offset+2:]

	// 仅访问完全存在的目录条目
	for index := 0; index < entries && (index+1)*12 <= len(directory); index++ {
		entry := directory[index*12:]
		if order.Uint16(entry) != orientationTag {
			continue
		}
		value := int(order.Uint16(entry[8:]))
		if order.Uint16(entry[2:]) != 3 || order.Uint32(entry[4:]) != 1 || value < 1 || value > 8 {
			return uprightOrientation
		}
		return value
	}
	return uprightOrientation
}

// centredOffset 在存储图片的一个轴上放置一个居中的裁剪区域
func centredOffset(spare int, mirrored bool) int {
	if mirrored {
		return spare - spare/2
	}
	return spare / 2
}

// squareAvatar 截取显示的中心正方形，确定其大小并使其垂直朝上
func squareAvatar(img image.Image, orientation int) *image.NRGBA {
	layout := placementFor(orientation)
	bounds := img.Bounds()
	side := min(bounds.Dx(), bounds.Dy())
	corner := bounds.Min.Add(image.Pt(
		centredOffset(bounds.Dx()-side, layout.mirrorX),
		centredOffset(bounds.Dy()-side, layout.mirrorY),
	))
	crop := image.Rectangle{Min: corner, Max: corner.Add(image.Pt(side, side))}

	size := min(side, avatarSide)
	scaled := image.NewNRGBA(image.Rect(0, 0, size, size))
	draw.CatmullRom.Scale(scaled, scaled.Bounds(), img, crop, draw.Src, nil)
	return upright(scaled, layout)
}

// upright 将存储的方形图片重新排列为显示方向
func upright(stored *image.NRGBA, layout placement) *image.NRGBA {
	if layout == (placement{}) {
		return stored
	}
	size := stored.Bounds().Dx()
	shown := image.NewNRGBA(stored.Bounds())

	// 从存储位置复制每个显示的像素
	for y := range size {
		for x := range size {
			column, row := x, y
			if layout.transposed {
				column, row = y, x
			}
			if layout.mirrorX {
				column = size - 1 - column
			}
			if layout.mirrorY {
				row = size - 1 - row
			}
			shown.SetNRGBA(x, y, stored.NRGBAAt(column, row))
		}
	}
	return shown
}
