package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// testPayload records whether it is written directly to a TCP connection.
type testPayload struct {
	*bytes.Reader
	err    error // returned after the last byte
	direct bool
}

func (x *testPayload) WriteTo(w io.Writer) (int64, error) {
	_, x.direct = w.(*net.TCPConn)
	n, err := x.Reader.WriteTo(w)
	if err == nil {
		err = x.err
	}
	return n, err
}

func TestVectoredListener(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 16<<10)
	errPayload := errors.New("payload error")

	type result struct {
		n      int64
		err    error
		direct bool
	}
	results := make(chan result, 1)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := &testPayload{Reader: bytes.NewReader(data)}
		switch r.URL.Path {
		case "/chunked":
			w.(http.Flusher).Flush()
		case "/error":
			p.err = errPayload
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		case "/overflow":
			w.Header().Set("Content-Length", strconv.Itoa(len(data)-1))
		default:
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		}

		n, err := w.(io.ReaderFrom).ReadFrom(p)
		results <- result{n: n, err: err, direct: p.direct}
	})}
	go func() { _ = srv.Serve(vectoredListener{ln}) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := &http.Client{Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)

	get := func(t *testing.T, path string) (body []byte, reused bool, res result) {
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), http.MethodGet, "http://"+ln.Addr().String()+path, nil)
		require.NoError(t, err)

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()

		body, err = io.ReadAll(resp.Body)
		require.NoError(t, err)

		return body, reused, <-results
	}

	t.Run("content length", func(t *testing.T) {
		for i := range 2 {
			body, reused, res := get(t, "/")
			require.True(t, bytes.Equal(data, body))
			require.Equal(t, i > 0, reused)
			require.NoError(t, res.err)
			require.EqualValues(t, len(data), res.n)
			require.True(t, res.direct)
		}
	})

	t.Run("chunked", func(t *testing.T) {
		body, _, res := get(t, "/chunked")
		require.True(t, bytes.Equal(data, body))
		require.NoError(t, res.err)
		require.False(t, res.direct)
	})

	t.Run("error after the last byte", func(t *testing.T) {
		_, _, res := get(t, "/error")
		require.ErrorIs(t, res.err, errPayload)
		require.True(t, res.direct)
	})

	t.Run("more than content length", func(t *testing.T) {
		body, _, _ := get(t, "/overflow")
		require.True(t, bytes.Equal(data[:len(data)-1], body))

		// extra bytes must not get into the next response
		body, reused, _ := get(t, "/")
		require.False(t, reused)
		require.True(t, bytes.Equal(data, body))
	})
}
