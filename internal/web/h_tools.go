package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/Catherium/internal/core"
	"github.com/ArgonHC/Catherium/internal/diag"
	"github.com/ArgonHC/Catherium/internal/sshx"
)

func (s *Server) toolsPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	req := diag.Request{Tool: q.Get("tool"), Target: q.Get("target")}
	req.Port, _ = strconv.Atoi(q.Get("port"))
	if req.Tool == "" {
		req.Tool = "ping"
	}
	s.renderTools(w, r, req, q.Get("from"), "", nil)
}

func (s *Server) renderTools(w http.ResponseWriter, r *http.Request, req diag.Request, from, output string, runErr error) {
	systems, _ := s.Core.Systems()
	var ssh []core.System
	for _, x := range systems {
		if x.Enabled && x.SSHReady() {
			ssh = append(ssh, x)
		}
	}
	if from == "" && len(ssh) > 0 && diag.FromSystem[req.Tool] && !diag.FromCatherium[req.Tool] {
		from = ssh[0].ID
	}
	data := map[string]any{"Req": req, "From": from, "Systems": ssh, "Tools": diag.Tools, "Output": output, "Ran": output != "" || runErr != nil}
	if runErr != nil {
		data["Error"] = runErr.Error()
	}
	s.render(w, r, "tools", "Network tools", "tools", data)
}

func (s *Server) toolsRun(w http.ResponseWriter, r *http.Request) {
	req := diag.Request{Tool: r.PostFormValue("tool"), Target: r.PostFormValue("target")}
	req.Port, _ = strconv.Atoi(r.PostFormValue("port"))
	from := r.PostFormValue("from")
	onSystem := from != "" && from != "catherium"
	actor := s.actor(r)
	if err := req.Validate(onSystem); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.renderTools(w, r, req, from, "", err)
		return
	}
	where := "Catherium"
	var out string
	var err error
	if onSystem {
		sys, lerr := s.Core.System(from)
		if lerr != nil {
			s.notFound(w, r)
			return
		}
		where = sys.Name
		res, rerr := s.Pool.RunTimeout(r.Context(), sys, req.Script(), nil, 64<<10, 60*time.Second)
		out = string(res.Stdout) + string(res.Stderr)
		var exit interface{ ExitStatus() int }
		switch {
		case rerr == nil:
		case errors.As(rerr, &exit):
			out += fmt.Sprintf("\n(exit code %d)", exit.ExitStatus())
		case errors.Is(rerr, sshx.ErrOutputTooLarge):
			out += "\n… (output cut)"
		default:
			err = rerr
		}
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		out, err = diag.Run(ctx, req)
		cancel()
	}
	detail := fmt.Sprintf("%s %s", req.Tool, req.Target)
	if req.Port > 0 && (req.Tool == "port" || req.Tool == "tls") {
		detail += " port " + strconv.Itoa(req.Port)
	}
	s.Core.Audit(actor, "tool.run", where, detail, err)
	if err != nil {
		s.renderTools(w, r, req, from, "", err)
		return
	}
	if strings.TrimSpace(out) == "" {
		out = "(no output)"
	}
	s.renderTools(w, r, req, from, out, nil)
}
