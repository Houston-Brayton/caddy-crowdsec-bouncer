// Copyright 2020 Herman Slatman
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// 	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package http

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	_ "github.com/hslatman/caddy-crowdsec-bouncer/appsec" // always include AppSec module when HTTP is added
	"github.com/hslatman/caddy-crowdsec-bouncer/crowdsec"
	"github.com/hslatman/caddy-crowdsec-bouncer/internal/httputils"
	"github.com/hslatman/caddy-crowdsec-bouncer/internal/servername"
)

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("crowdsec", parseCaddyfileHandlerDirective)
}

// Handler matches request IPs to CrowdSec decisions to (dis)allow access.
type Handler struct {
	logger   *zap.Logger
	crowdsec *crowdsec.CrowdSec
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.crowdsec",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision sets up the CrowdSec handler.
func (h *Handler) Provision(ctx caddy.Context) error {
	crowdsecAppIface, err := ctx.App("crowdsec")
	if err != nil {
		return fmt.Errorf("getting crowdsec app: %v", err)
	}
	h.crowdsec = crowdsecAppIface.(*crowdsec.CrowdSec)

	h.logger = ctx.Logger(h)

	return nil
}

// Validate ensures the app's configuration is valid.
func (h *Handler) Validate() error {
	if h.crowdsec == nil {
		return errors.New("crowdsec app not available")
	}

	return nil
}

// Cleanup cleans up resources when the module is being stopped.
func (h *Handler) Cleanup() error {
	if h.logger == nil {
		return nil
	}

	_ = h.logger.Sync() // nolint

	return nil
}

// ServeHTTP is the Caddy handler for serving HTTP requests.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	var (
		ctx    = r.Context()
		ip     netip.Addr
		server = servername.FromContext(ctx)
		module = "http"
	)

	ctx, ip = httputils.EnsureIP(ctx)
	ctx = h.crowdsec.IncrementProcessedRequests(ctx, server, module, ip.Is6())
	r = r.WithContext(ctx)

	isAllowed, decision, err := h.crowdsec.IsAllowed(ip)
	if err != nil {
		return err // TODO: return error here? Or just log it and continue serving
	}

	// TODO: if the IP is allowed, should we (temporarily) put it in an explicit allowlist for quicker check?

	if !isAllowed {
		// TODO: maybe some configuration to override the type of action with a ban, some default, something like that?
		typ := *decision.Type
		value := *decision.Value
		duration := *decision.Duration
		origin := *decision.Origin
		scenario := *decision.Scenario

		// CrowdSec decision attribution is exposed via two complementary mechanisms:
		//
		// 1) SetVar on the request context (below) — publishes decision fields as
		//    {http.vars.crowdsec.decision.*} placeholders. Caddy handlers that run
		//    later in the chain (e.g., log_append, header, respond) can read these.
		//
		//    IMPORTANT LIMITATION: the bouncer short-circuits on block — it returns
		//    before calling next.ServeHTTP — which means handlers ordered after the
		//    bouncer will NOT execute on blocked requests. In practice, this makes
		//    the SetVars inaccessible to Caddy's access log pipeline by default,
		//    because log_append directives (which populate access log fields from
		//    placeholders) sit after the bouncer in the standard directive order.
		//    The SetVars remain useful for route configurations that read them
		//    before the bouncer runs, or for custom handlers that bypass the
		//    default ordering, but they're not a reliable path to the access log.
		//
		// 2) Structured logger emit (below) — writes a "blocked request" event
		//    through the bouncer's logger, carrying the same decision fields plus
		//    the Caddy request UUID. This flows through the default logger pipeline
		//    and is the reliable path for correlating enforcement events with
		//    access log entries downstream (e.g., in Vector/Loki/Grafana by
		//    joining on request_id).
		//
		// Both mechanisms are provided because they serve different use cases.
		caddyhttp.SetVar(ctx, "crowdsec.decision.id", decision.ID)
		caddyhttp.SetVar(ctx, "crowdsec.decision.origin", origin)
		caddyhttp.SetVar(ctx, "crowdsec.decision.type", typ)
		caddyhttp.SetVar(ctx, "crowdsec.decision.scenario", scenario)
		caddyhttp.SetVar(ctx, "crowdsec.decision.duration", duration)
		caddyhttp.SetVar(ctx, "crowdsec.decision.value", value)

		h.logger.Info("blocked request",
			zap.String("request_id", requestID(r)),
			zap.String("client_ip", ip.String()),
			zap.Int64("decision_id", decision.ID),
			zap.String("decision_origin", origin),
			zap.String("decision_type", typ),
			zap.String("decision_scenario", scenario),
			zap.String("decision_duration", duration),
			zap.String("decision_value", value),
		)

		if err := httputils.WriteResponse(w, h.logger, typ, value, duration, 0); err != nil {
			h.crowdsec.IncrementBlockedRequests(server, origin, typ, ip.Is6()) // TODO: properly set the action that was performed
			return err
		}

		h.crowdsec.IncrementBlockedRequests(server, origin, typ, ip.Is6()) // TODO: properly set the action that was performed

		return nil
	}

	// Continue down the handler stack
	if err := next.ServeHTTP(w, r); err != nil {
		return err
	}

	return nil
}

// UnmarshalCaddyfile implements caddyfile.Unmarshaler.
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	return nil
}

// parseCaddyfileHandlerDirective parses the `crowdsec` Caddyfile directive
func parseCaddyfileHandlerDirective(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var handler Handler
	err := handler.UnmarshalCaddyfile(h.Dispenser)
	return &handler, err
}

// requestID returns the Caddy-assigned UUID for this request, used for
// correlating bouncer log events with access log entries. Returns empty
// string if the Caddy replacer isn't available on the context (shouldn't
// happen in normal operation, but we don't want to panic if it's missing).
func requestID(r *http.Request) string {
	repl, ok := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	if !ok {
		return ""
	}
	id, _ := repl.GetString("http.request.uuid")
	return id
}

// Interface guards
var (
	_ caddy.Module                = (*Handler)(nil)
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
)
