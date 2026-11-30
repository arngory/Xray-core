package splithttp

import (
	"io"
	"net"
	"time"
)

type splitConn struct {
	writer     io.WriteCloser
	reader     io.ReadCloser
	remoteAddr net.Addr
	localAddr  net.Addr
	onClose    func()
	// fork: the deadlines of a stream-one connection on the server, its stream's; nil elsewhere (FORK.md, 8).
	deadlines *streamDeadlines
	// fork: lets the stream go from those that wait for their UUID; nil elsewhere (FORK.md, 8).
	authenticated func()
}

// Authenticated is called by VLESS once it found the user of the connection (FORK.md, 8).
func (c *splitConn) Authenticated() {
	if c.authenticated != nil {
		c.authenticated()
	}
}

func (c *splitConn) Write(b []byte) (int, error) {
	return c.writer.Write(b)
}

func (c *splitConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *splitConn) Close() error {
	if c.onClose != nil {
		c.onClose()
	}

	err := c.writer.Close()
	err2 := c.reader.Close()
	if err != nil {
		return err
	}

	if err2 != nil {
		return err
	}

	return nil
}

func (c *splitConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *splitConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *splitConn) SetDeadline(t time.Time) error {
	if c.deadlines != nil { // fork
		return c.deadlines.set(t, true, true)
	}
	// TODO cannot do anything useful
	return nil
}

func (c *splitConn) SetReadDeadline(t time.Time) error {
	if c.deadlines != nil { // fork
		return c.deadlines.set(t, true, false)
	}
	// TODO cannot do anything useful
	return nil
}

func (c *splitConn) SetWriteDeadline(t time.Time) error {
	if c.deadlines != nil { // fork
		return c.deadlines.set(t, false, true)
	}
	// TODO cannot do anything useful
	return nil
}
