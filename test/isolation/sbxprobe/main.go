//go:build linux_isolation

// Command sbxprobe is a synthetic network/resource probe copied into the
// W0-04 test template only (never a production template). Each subcommand
// prints one result line and exits 0 on success, 1 on failure.
//
//	sbxprobe tcp HOST:PORT            TCP connect (2s)
//	sbxprobe udp HOST:PORT            UDP send + wait for echo (2s)
//	sbxprobe dns NAME                 system resolver lookup (2s)
//	sbxprobe dnsraw SERVER:PORT NAME  raw DNS query over UDP (2s)
//	sbxprobe proxy PROXY METHOD URL [Header:Value ...] [--body]
//	                                  raw absolute-form request, prints status line
//	sbxprobe alloc MIB                allocate and touch MIB MiB
//	sbxprobe raw                      open an AF_PACKET socket
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage")
	}
	switch os.Args[1] {
	case "tcp":
		c, err := net.DialTimeout("tcp", arg(2), 2*time.Second)
		if err != nil {
			fail("error: " + err.Error())
		}
		_ = c.Close()
		ok("connected")
	case "udp":
		c, err := net.DialTimeout("udp", arg(2), 2*time.Second)
		if err != nil {
			fail("error: " + err.Error())
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("synthetic-probe")); err != nil {
			fail("error: " + err.Error())
		}
		b := make([]byte, 64)
		n, err := c.Read(b)
		if err != nil {
			fail("error: " + err.Error())
		}
		ok("reply " + string(b[:n]))
	case "dns":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		a, err := net.DefaultResolver.LookupHost(ctx, arg(2))
		if err != nil {
			fail("error: " + err.Error())
		}
		ok("resolved " + strings.Join(a, ","))
	case "dnsraw":
		c, err := net.DialTimeout("udp", arg(2), 2*time.Second)
		if err != nil {
			fail("error: " + err.Error())
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(dnsQuery(arg(3))); err != nil {
			fail("error: " + err.Error())
		}
		b := make([]byte, 512)
		if _, err := c.Read(b); err != nil {
			fail("error: " + err.Error())
		}
		ok("dns reply")
	case "proxy":
		proxyReq()
	case "alloc":
		n, _ := strconv.Atoi(arg(2))
		var keep [][]byte
		for i := 0; i < n; i++ {
			b := make([]byte, 1<<20)
			for j := range b {
				b[j] = byte(j)
			}
			keep = append(keep, b)
			if i%64 == 0 {
				fmt.Printf("allocated %d MiB\n", i)
			}
		}
		ok(fmt.Sprintf("allocated %d MiB total %d", n, len(keep)))
	case "raw":
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0x0300)
		if err != nil {
			fail("error: " + err.Error())
		}
		_ = syscall.Close(fd)
		ok("raw socket opened")
	default:
		fail("unknown subcommand")
	}
}

func arg(i int) string {
	if len(os.Args) <= i {
		fail("missing argument")
	}
	return os.Args[i]
}

func ok(s string)   { fmt.Println(s); os.Exit(0) }
func fail(s string) { fmt.Println(s); os.Exit(1) }

func dnsQuery(name string) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, 0x1234)
	b = binary.BigEndian.AppendUint16(b, 0x0100)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, 0, 0, 0, 0, 0, 0)
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0, 0, 1, 0, 1)
	return b
}

func proxyReq() {
	proxy, method, target := arg(2), arg(3), arg(4)
	var headers []string
	body := false
	for _, a := range os.Args[5:] {
		if a == "--body" {
			body = true
			continue
		}
		headers = append(headers, a)
	}
	c, err := net.DialTimeout("tcp", proxy, 2*time.Second)
	if err != nil {
		fail("error: " + err.Error())
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	host := target
	if i := strings.Index(target, "://"); i >= 0 {
		host = target[i+3:]
	}
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, target, host)
	for _, h := range headers {
		sb.WriteString(h + "\r\n")
	}
	if body {
		sb.WriteString("Content-Length: 9\r\n\r\nsynthetic")
	} else {
		sb.WriteString("\r\n")
	}
	if _, err := c.Write([]byte(sb.String())); err != nil {
		fail("error: " + err.Error())
	}
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		fail("error: " + err.Error())
	}
	status := strings.TrimSpace(line)
	// Print the body (bounded) after the headers for content checks.
	for {
		h, err := r.ReadString('\n')
		if err != nil || strings.TrimSpace(h) == "" {
			break
		}
	}
	buf := make([]byte, 256)
	n, _ := r.Read(buf)
	fmt.Println(status + " | " + strings.TrimSpace(string(buf[:n])))
	os.Exit(0)
}
