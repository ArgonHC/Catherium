// Package qr encodes short texts (URLs, otpauth URIs) as QR codes (ISO/IEC
// 18004, byte mode, error correction level M, versions 1–20) and renders them
// as SVG. It follows the well-known reference structure of Project Nayuki's
// QR Code generator.
package qr

import (
	"errors"
	"fmt"
	"image"
	"image/color"
	"strings"
)

// Code is an encoded symbol; Modules[y][x] is true for dark modules.
type Code struct {
	Version int
	Size    int
	Modules [][]bool
}

// per version (index = version) for level M:
// ec codewords per block, blocks in group 1, data cw per block in group 1, blocks in group 2, data cw in group 2
var blocksM = [21][5]int{
	{},
	{10, 1, 16, 0, 0}, {16, 1, 28, 0, 0}, {26, 1, 44, 0, 0}, {18, 2, 32, 0, 0}, {24, 2, 43, 0, 0},
	{16, 4, 27, 0, 0}, {18, 4, 31, 0, 0}, {22, 2, 38, 2, 39}, {22, 3, 36, 2, 37}, {26, 4, 43, 1, 44},
	{30, 1, 50, 4, 51}, {22, 6, 36, 2, 37}, {22, 8, 37, 1, 38}, {24, 4, 40, 5, 41}, {24, 5, 41, 5, 42},
	{28, 7, 45, 3, 46}, {28, 10, 46, 1, 47}, {26, 9, 43, 4, 44}, {26, 3, 44, 11, 45}, {26, 3, 41, 13, 42},
}

var alignPos = [21][]int{
	{}, {}, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50},
	{6, 30, 54}, {6, 32, 58}, {6, 34, 62}, {6, 26, 46, 66}, {6, 26, 48, 70}, {6, 26, 50, 74}, {6, 30, 54, 78},
	{6, 30, 56, 82}, {6, 30, 58, 86}, {6, 34, 62, 90},
}

func dataCapacity(v int) int {
	b := blocksM[v]
	return b[1]*b[2] + b[3]*b[4]
}

// Encode builds the smallest symbol that holds text.
func Encode(text string) (*Code, error) {
	data := []byte(text)
	for v := 1; v <= 20; v++ {
		ccBits := 8
		if v >= 10 {
			ccBits = 16
		}
		need := 4 + ccBits + 8*len(data)
		if need > dataCapacity(v)*8 {
			continue
		}
		return build(v, data, ccBits), nil
	}
	return nil, errors.New("qr: text too long")
}

type bitBuf struct {
	b []byte
	n int
}

func (bb *bitBuf) put(v uint, bits int) {
	for i := bits - 1; i >= 0; i-- {
		if bb.n%8 == 0 {
			bb.b = append(bb.b, 0)
		}
		if (v>>uint(i))&1 == 1 {
			bb.b[bb.n/8] |= 0x80 >> uint(bb.n%8)
		}
		bb.n++
	}
}

func build(v int, data []byte, ccBits int) *Code {
	capBytes := dataCapacity(v)
	var bb bitBuf
	bb.put(0x4, 4)
	bb.put(uint(len(data)), ccBits)
	for _, c := range data {
		bb.put(uint(c), 8)
	}
	term := capBytes*8 - bb.n
	if term > 4 {
		term = 4
	}
	bb.put(0, term)
	if bb.n%8 != 0 {
		bb.put(0, 8-bb.n%8)
	}
	for pad := byte(0xEC); len(bb.b) < capBytes; pad ^= 0xEC ^ 0x11 {
		bb.b = append(bb.b, pad)
	}
	codewords := interleave(v, bb.b)
	c := &Code{Version: v, Size: v*4 + 17}
	c.Modules = make([][]bool, c.Size)
	fn := make([][]bool, c.Size)
	for i := range c.Modules {
		c.Modules[i] = make([]bool, c.Size)
		fn[i] = make([]bool, c.Size)
	}
	c.drawFunction(fn)
	c.drawCodewords(fn, codewords)
	best, bestPen := 0, -1
	for m := 0; m < 8; m++ {
		c.applyMask(fn, m)
		c.drawFormat(fn, m)
		if p := c.penalty(); bestPen < 0 || p < bestPen {
			best, bestPen = m, p
		}
		c.applyMask(fn, m) // undo
	}
	c.applyMask(fn, best)
	c.drawFormat(fn, best)
	return c
}

func (c *Code) set(fn [][]bool, x, y int, dark bool) {
	c.Modules[y][x] = dark
	fn[y][x] = true
}

func (c *Code) drawFunction(fn [][]bool) {
	n := c.Size
	for i := 0; i < n; i++ {
		c.set(fn, 6, i, i%2 == 0)
		c.set(fn, i, 6, i%2 == 0)
	}
	for _, p := range [][2]int{{3, 3}, {n - 4, 3}, {3, n - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := p[0]+dx, p[1]+dy
				if x < 0 || y < 0 || x >= n || y >= n {
					continue
				}
				d := max(abs(dx), abs(dy))
				c.set(fn, x, y, d != 2 && d != 4)
			}
		}
	}
	al := alignPos[c.Version]
	for i := range al {
		for j := range al {
			if (i == 0 && j == 0) || (i == 0 && j == len(al)-1) || (i == len(al)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.set(fn, al[i]+dx, al[j]+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	c.drawFormat(fn, 0)
	if c.Version >= 7 {
		rem := c.Version
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := c.Version<<12 | rem
		for i := 0; i < 18; i++ {
			bit := (bits>>uint(i))&1 == 1
			a, b := n-11+i%3, i/3
			c.set(fn, a, b, bit)
			c.set(fn, b, a, bit)
		}
	}
}

func (c *Code) drawFormat(fn [][]bool, mask int) {
	data := 0<<3 | mask // level M = 0
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return (bits>>uint(i))&1 == 1 }
	n := c.Size
	for i := 0; i <= 5; i++ {
		c.set(fn, 8, i, bit(i))
	}
	c.set(fn, 8, 7, bit(6))
	c.set(fn, 8, 8, bit(7))
	c.set(fn, 7, 8, bit(8))
	for i := 9; i < 15; i++ {
		c.set(fn, 14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		c.set(fn, n-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.set(fn, 8, n-15+i, bit(i))
	}
	c.set(fn, 8, n-8, true)
}

func (c *Code) drawCodewords(fn [][]bool, data []byte) {
	n := c.Size
	i := 0
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < n; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				upward := (right+1)&2 == 0
				y := vert
				if upward {
					y = n - 1 - vert
				}
				if !fn[y][x] && i < len(data)*8 {
					c.Modules[y][x] = (data[i>>3]>>(7-uint(i&7)))&1 == 1
					i++
				}
			}
		}
	}
}

func (c *Code) applyMask(fn [][]bool, m int) {
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			var inv bool
			switch m {
			case 0:
				inv = (x+y)%2 == 0
			case 1:
				inv = y%2 == 0
			case 2:
				inv = x%3 == 0
			case 3:
				inv = (x+y)%3 == 0
			case 4:
				inv = (x/3+y/2)%2 == 0
			case 5:
				inv = x*y%2+x*y%3 == 0
			case 6:
				inv = (x*y%2+x*y%3)%2 == 0
			case 7:
				inv = ((x+y)%2+x*y%3)%2 == 0
			}
			if !fn[y][x] && inv {
				c.Modules[y][x] = !c.Modules[y][x]
			}
		}
	}
}

func (c *Code) penalty() int {
	n, p, dark := c.Size, 0, 0
	at := func(x, y int, row bool) bool {
		if row {
			return c.Modules[y][x]
		}
		return c.Modules[x][y]
	}
	for _, row := range []bool{true, false} {
		for y := 0; y < n; y++ {
			run := 1
			for x := 1; x < n; x++ {
				if at(x, y, row) == at(x-1, y, row) {
					run++
					if run == 5 {
						p += 3
					} else if run > 5 {
						p++
					}
				} else {
					run = 1
				}
			}
			for x := 0; x+10 < n; x++ {
				pat := [11]bool{}
				for k := 0; k < 11; k++ {
					pat[k] = at(x+k, y, row)
				}
				a := [11]bool{true, false, true, true, true, false, true, false, false, false, false}
				b := [11]bool{false, false, false, false, true, false, true, true, true, false, true}
				if pat == a || pat == b {
					p += 40
				}
			}
		}
	}
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			v := c.Modules[y][x]
			if v == c.Modules[y][x+1] && v == c.Modules[y+1][x] && v == c.Modules[y+1][x+1] {
				p += 3
			}
		}
	}
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if c.Modules[y][x] {
				dark++
			}
		}
	}
	pct := dark * 100 / (n * n)
	p += abs(pct-50) / 5 * 10
	return p
}

// Reed–Solomon over GF(256), polynomial 0x11D.
func gfMul(x, y byte) byte {
	var z int
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= int((y>>uint(i))&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(degree int) []byte {
	res := make([]byte, degree)
	res[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			res[j] = gfMul(res[j], root)
			if j+1 < degree {
				res[j] ^= res[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return res
}

func rsRemainder(data, div []byte) []byte {
	res := make([]byte, len(div))
	for _, b := range data {
		f := b ^ res[0]
		copy(res, res[1:])
		res[len(res)-1] = 0
		for i := range res {
			res[i] ^= gfMul(div[i], f)
		}
	}
	return res
}

func interleave(v int, data []byte) []byte {
	b := blocksM[v]
	ecLen := b[0]
	var blocks, ecs [][]byte
	div := rsDivisor(ecLen)
	off := 0
	for g := 0; g < 2; g++ {
		cnt, size := b[1+2*g], b[2+2*g]
		for i := 0; i < cnt; i++ {
			blk := data[off : off+size]
			off += size
			blocks = append(blocks, blk)
			ecs = append(ecs, rsRemainder(blk, div))
		}
	}
	var out []byte
	maxLen := 0
	for _, blk := range blocks {
		maxLen = max(maxLen, len(blk))
	}
	for i := 0; i < maxLen; i++ {
		for _, blk := range blocks {
			if i < len(blk) {
				out = append(out, blk[i])
			}
		}
	}
	for i := 0; i < ecLen; i++ {
		for _, e := range ecs {
			out = append(out, e[i])
		}
	}
	return out
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// SVG renders the code with a 4-module quiet zone; px is the rendered width.
func (c *Code) SVG(px int) string {
	n := c.Size + 8
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges" role="img" aria-label="QR code">`, n, n, px, px)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/><path fill="#000000" d="`, n, n)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.Modules[y][x] {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}

// Image renders the code as a grayscale image with scale pixels per module.
func (c *Code) Image(scale int) image.Image {
	n := (c.Size + 8) * scale
	img := image.NewGray(image.Rect(0, 0, n, n))
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			mx, my := x/scale-4, y/scale-4
			v := uint8(255)
			if mx >= 0 && my >= 0 && mx < c.Size && my < c.Size && c.Modules[my][mx] {
				v = 0
			}
			img.SetGray(x, y, color.Gray{Y: v})
		}
	}
	return img
}

// SVGString encodes text and renders it; it returns "" if the text is too long.
func SVGString(text string, px int) string {
	c, err := Encode(text)
	if err != nil {
		return ""
	}
	return c.SVG(px)
}
