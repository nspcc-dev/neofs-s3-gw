package main

import (
	"io"
	"net"
)

// vectoredListener accepts TCP connections that send multi-buffer payloads with
// writev. It must not be used under TLS.
type vectoredListener struct {
	net.Listener
}

func (l vectoredListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	if tc, ok := c.(*net.TCPConn); ok {
		return vectoredConn{tc}, nil
	}

	return c, nil
}

type vectoredConn struct {
	*net.TCPConn
}

// ReadFrom lets an [io.WriterTo] source write itself into the TCP connection.
//
// Since Go 1.27, the HTTP server limits the source by Content-Length, which
// hides WriteTo and the error following the last byte, e.g. payload checksum
// mismatch. So the limit is dropped: the server does not reuse the connection
// if the number of written bytes differs from Content-Length.
func (c vectoredConn) ReadFrom(r io.Reader) (int64, error) {
	src := r
	lr, limited := r.(*io.LimitedReader)
	if limited {
		src = lr.R
	}

	wt, ok := src.(io.WriterTo)
	if !ok {
		return c.TCPConn.ReadFrom(r)
	}

	n, err := wt.WriteTo(c.TCPConn)
	if limited {
		lr.N -= n
	}
	return n, err
}
