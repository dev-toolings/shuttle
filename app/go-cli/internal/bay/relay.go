package bay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

// Relay is the only Bay task on the trusted edge network. The helper supplies
// every upstream. Branch images are attached only to their private overlay.
func Relay(ctx context.Context) error {
	marker := os.Getenv("BAY_GENERATION")
	if marker == "" {
		return errors.New("missing Bay route generation")
	}
	errs := make(chan error, 8)
	for port, key := range map[string]string{"8080": "BAY_PRIMARY", "8081": "BAY_API", "8082": "BAY_TEST_API"} {
		target := os.Getenv(key)
		if target == "" {
			continue
		}
		u, err := url.ParseRequestURI(target)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("invalid Bay relay upstream")
		}
		proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(u); r.SetXForwarded() }}
		proxy.ModifyResponse = func(r *http.Response) error {
			r.Header.Set("X-Shuttle-Bay", marker)
			r.Header.Set("Cache-Control", "private, no-store")
			return nil
		}
		srv := &http.Server{Addr: ":" + port, Handler: proxy, ReadHeaderTimeout: 5 * time.Second}
		go func() { errs <- srv.ListenAndServe() }()
		defer srv.Close()
	}
	dialDatabase := func() (net.Conn, error) {
		return net.DialTimeout("unix", "/var/run/postgresql/.s.PGSQL.5432", 3*time.Second)
	}
	if db := os.Getenv("BAY_DATABASE"); db != "" {
		if !dbName.MatchString(db) {
			return errors.New("invalid Bay database")
		}
		l, err := net.Listen("tcp", ":5432")
		if err != nil {
			return err
		}
		defer l.Close()
		go relayConnections(l, errs, func(c net.Conn) { proxyDatabaseTo(c, db, dialDatabase) })
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errs:
		return err
	}
}

func relayConnections(listener net.Listener, errs chan<- error, handle func(net.Conn)) {
	for {
		c, err := listener.Accept()
		if err != nil {
			errs <- err
			return
		}
		go handle(c)
	}
}

func proxyDatabaseTo(c net.Conn, db string, dial func() (net.Conn, error)) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var size [4]byte
	if _, e := io.ReadFull(c, size[:]); e != nil {
		return
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < 9 || n > 10000 {
		return
	}
	b := make([]byte, n-4)
	if _, e := io.ReadFull(c, b); e != nil {
		return
	}
	if binary.BigEndian.Uint32(b) != 196608 {
		return
	}
	fields := bytes.Split(b[4:], []byte{0})
	if len(fields) < 4 || len(fields)%2 != 0 || len(fields[len(fields)-1]) != 0 || len(fields[len(fields)-2]) != 0 {
		return
	}
	vals := map[string]string{}
	for i := 0; i < len(fields)-2; i += 2 {
		key := string(fields[i])
		if _, ok := vals[key]; ok {
			return
		}
		vals[key] = string(fields[i+1])
	}
	if vals["user"] != db || vals["database"] != db || vals["replication"] != "" {
		return
	}
	upstream, e := dial()
	if e != nil {
		return
	}
	defer upstream.Close()
	if _, e = upstream.Write(append(size[:], b...)); e != nil {
		return
	}
	c.SetDeadline(time.Time{})
	relayStreams(c, upstream)
}

func relayStreams(c, upstream net.Conn) {
	go func() {
		io.Copy(upstream, c)
		switch conn := upstream.(type) {
		case *net.UnixConn:
			conn.CloseWrite()
		case *net.TCPConn:
			conn.CloseWrite()
		default:
			upstream.Close()
		}
	}()
	io.Copy(c, upstream)
}

func RuntimeAPI(profile string, apiPort int) string {
	if profile == "full" {
		return fmt.Sprintf("http://api:%d", apiPort)
	}
	return "http://relay:8082"
}

func ImageRepository(project, component string) string {
	return "127.0.0.1:5000/bay/" + project + "/" + component
}
func ImageDigest(ref string) string { _, digest, _ := strings.Cut(ref, "@"); return digest }
