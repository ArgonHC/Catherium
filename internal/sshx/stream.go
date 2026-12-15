package sshx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ArgonHC/Catherium/internal/core"
)

// TailBuffer keeps the last Limit bytes written to it. It is safe for
// concurrent use, so a job can show the output of a running command.
type TailBuffer struct {
	Limit int

	mu      sync.Mutex
	buf     []byte
	dropped int64
}

// Write appends b and drops the oldest bytes beyond the limit.
func (t *TailBuffer) Write(b []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, b...)
	if over := len(t.buf) - t.Limit; t.Limit > 0 && over > 0 {
		t.dropped += int64(over)
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	return len(b), nil
}

// String returns the kept output with a note about cut output.
func (t *TailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dropped > 0 {
		return fmt.Sprintf("… (%d earlier bytes not kept)\n", t.dropped) + string(t.buf)
	}
	return string(t.buf)
}

// ExitCode returns the remote exit code of err (-1 when there is none).
func ExitCode(err error) int {
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		return exit.ExitStatus()
	}
	if err == nil {
		return 0
	}
	return -1
}

// session opens a session on the pooled connection and reconnects once if
// the connection turned out to be dead.
func (p *Pool) session(ctx context.Context, s core.System) (*ssh.Session, error) {
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		var cl *ssh.Client
		if cl, err = p.client(ctx, s); err != nil {
			return nil, err
		}
		var sess *ssh.Session
		if sess, err = cl.NewSession(); err == nil {
			return sess, nil
		}
		p.Drop(s.ID)
	}
	return nil, err
}

// RunStream runs cmd and writes stdout and stderr to out as they arrive,
// without a size limit (out decides what to keep). The error is an
// *ssh.ExitError for a non-zero exit code.
func (p *Pool) RunStream(ctx context.Context, s core.System, cmd string, stdin io.Reader, out io.Writer, timeout time.Duration) error {
	w := &lockedWriter{w: out}
	return p.RunTo(ctx, s, cmd, stdin, w, w, timeout)
}

// RunTo runs cmd with separate writers for stdout and stderr.
func (p *Pool) RunTo(ctx context.Context, s core.System, cmd string, stdin io.Reader, stdout, stderr io.Writer, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sess, err := p.session(ctx, s)
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdout, sess.Stderr = stdout, stderr
	if stdin != nil {
		sess.Stdin = stdin
	}
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		sess.Signal(ssh.SIGKILL)
		sess.Close()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("time limit of %s exceeded", timeout)
		}
		return ctx.Err()
	case err := <-done:
		return err
	}
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// PipeResult describes a relay transfer.
type PipeResult struct {
	Bytes    int64
	SrcErr   error
	DstErr   error
	Duration time.Duration
}

// Pipe runs srcCmd on src and dstCmd on dst and streams the standard output
// of srcCmd into the standard input of dstCmd through Catherium. Messages
// of both commands go to log. bytes, when set, is updated while data flows.
func (p *Pool) Pipe(ctx context.Context, src core.System, srcCmd string, dst core.System, dstCmd string, log io.Writer, timeout time.Duration, bytes *atomic.Int64) (PipeResult, error) {
	start := time.Now()
	var res PipeResult
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	srcSess, err := p.session(ctx, src)
	if err != nil {
		return res, fmt.Errorf("source %s: %w", src.Name, err)
	}
	defer srcSess.Close()
	dstSess, err := p.session(ctx, dst)
	if err != nil {
		return res, fmt.Errorf("destination %s: %w", dst.Name, err)
	}
	defer dstSess.Close()
	lw := &lockedWriter{w: log}
	srcSess.Stderr = &prefixWriter{w: lw, prefix: "[" + src.Name + "] "}
	dstSess.Stdout = &prefixWriter{w: lw, prefix: "[" + dst.Name + "] "}
	dstSess.Stderr = dstSess.Stdout
	srcOut, err := srcSess.StdoutPipe()
	if err != nil {
		return res, err
	}
	dstIn, err := dstSess.StdinPipe()
	if err != nil {
		return res, err
	}
	if bytes == nil {
		bytes = new(atomic.Int64)
	}
	if err := dstSess.Start(dstCmd); err != nil {
		return res, fmt.Errorf("destination %s: %w", dst.Name, err)
	}
	if err := srcSess.Start(srcCmd); err != nil {
		return res, fmt.Errorf("source %s: %w", src.Name, err)
	}
	copyDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(dstIn, &countingReader{r: srcOut, n: bytes})
		dstIn.Close()
		copyDone <- err
	}()
	srcDone := make(chan error, 1)
	dstDone := make(chan error, 1)
	go func() { srcDone <- srcSess.Wait() }()
	go func() { dstDone <- dstSess.Wait() }()
	var gotSrc, gotDst bool
	for !gotSrc || !gotDst {
		select {
		case <-ctx.Done():
			srcSess.Signal(ssh.SIGKILL)
			dstSess.Signal(ssh.SIGKILL)
			srcSess.Close()
			dstSess.Close()
			res.Bytes, res.Duration = bytes.Load(), time.Since(start)
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return res, fmt.Errorf("time limit of %s exceeded", timeout)
			}
			return res, ctx.Err()
		case err := <-copyDone:
			if err != nil {
				srcSess.Close() // the destination stopped reading
			}
			copyDone = nil
		case res.SrcErr = <-srcDone:
			gotSrc = true
		case res.DstErr = <-dstDone:
			gotDst = true
			if !gotSrc {
				srcSess.Close()
			}
		}
	}
	res.Bytes, res.Duration = bytes.Load(), time.Since(start)
	return res, nil
}

type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n.Add(int64(n))
	return n, err
}

// prefixWriter prefixes each line with the system name.
type prefixWriter struct {
	w      io.Writer
	prefix string
	mid    bool
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	var out []byte
	for _, c := range b {
		if !p.mid {
			out = append(out, p.prefix...)
			p.mid = true
		}
		out = append(out, c)
		if c == '\n' {
			p.mid = false
		}
	}
	if _, err := p.w.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}
