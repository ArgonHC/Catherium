package certacme

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

func dnsReverse(ip net.IP) (string, error) {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", v4[3], v4[2], v4[1], v4[0]), nil
	}
	v6 := ip.To16()
	if v6 == nil {
		return "", errors.New("invalid IP")
	}
	var b strings.Builder
	const hexd = "0123456789abcdef"
	for i := len(v6) - 1; i >= 0; i-- {
		b.WriteByte(hexd[v6[i]&0xf])
		b.WriteByte('.')
		b.WriteByte(hexd[v6[i]>>4])
		b.WriteByte('.')
	}
	b.WriteString("ip6.arpa.")
	return b.String(), nil
}
