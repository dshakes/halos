package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/dshakes/halos/internal/policy"
)

// Roles (ADR-0015). Policy identity.roles maps IdP groups to them;
// identity.adminGroups also grants RoleAdmin.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleApprover = "approver"
	RoleAuditor  = "auditor"
	RoleAdmin    = "admin"
)

// Roles lists every role in display order (policy.ConsoleRoles, which
// validates identity.roleBindings; TestRolesMatchPolicy keeps them equal).
var Roles = []string{RoleViewer, RoleOperator, RoleApprover, RoleAuditor, RoleAdmin}

// perm is what a route needs. Roles grant permissions; routes never name roles,
// so adding a role is one rolePerms line and no route changes.
type perm string

const (
	permSession perm = "session" // any logged-in user: self-service and own data
	permRead    perm = "read"    // fleet, devices, releases, rollouts, experiments, toggles, policy, other users' assignments
	permOperate perm = "operate" // kill switch, experiment status
	permApprove perm = "approve" // decide access requests, see everyone's requests
	permAudit   perm = "audit"   // read and export the audit log and the session ledger
	permAdmin   perm = "admin"   // device and session revocation, toggle proposals, launcher setup
)

// rolePerms: auditor deliberately lacks read (separation of duties: map the
// same group to viewer too if an auditor should also see the fleet).
var rolePerms = map[string][]perm{
	RoleViewer:   {permRead},
	RoleOperator: {permRead, permOperate},
	RoleApprover: {permRead, permApprove},
	RoleAuditor:  {permAudit},
	RoleAdmin:    {permRead, permOperate, permApprove, permAudit, permAdmin},
}

// routePerms is the authorization table: every console/API route that takes a
// session cookie, and the permission it needs. A route registered through
// s.route but missing here is denied to everyone (TestRoutePermsCoverMux keeps
// the two in step). Public and token-authenticated routes are not in it.
var routePerms = map[string]perm{
	"GET /api/v1/capabilities":       permSession,
	"GET /api/v1/harnesses":          permSession,
	"GET /api/v1/whoami":             permSession, // other users need permRead, checked in the handler
	"GET /api/v1/me":                 permSession,
	"GET /api/v1/me/devices":         permSession,
	"GET /api/v1/catalog":            permSession,
	"POST /api/v1/launch/{launcher}": permSession,
	"POST /api/v1/requests":          permSession,
	"GET /api/v1/requests":           permSession, // everyone's need permApprove, filtered in the handler

	"GET /api/v1/fleet":              permRead,
	"GET /api/v1/agents":             permSession, // the same registry data as /harnesses, which any session reads
	"GET /api/v1/budgets":            permRead,    // spend per user, group, ring and org (ADR-0017)
	"GET /api/v1/devices":            permRead,
	"GET /api/v1/devices/{id}":       permRead,
	"GET /api/v1/policy":             permRead,
	"GET /api/v1/releases":           permRead,
	"GET /api/v1/experiments":        permRead,
	"GET /api/v1/experiments/{name}": permRead,
	"GET /api/v1/rollouts":           permRead,
	"GET /api/v1/rollouts/{name}":    permRead,
	"GET /api/v1/toggles":            permRead,
	"GET /api/v1/toggles/{name}":     permRead,
	"GET /api/v1/killswitch":         permRead,
	"GET /api/v1/freeze":             permRead, // incident freeze and every ring's freeze windows (ADR-0030)
	"GET /api/v1/cloud-agents":       permRead, // cloud agent tasks and alerts (ADR-0034)

	"GET /api/v1/rollouts/{name}/approvals": permRead,

	"POST /api/v1/experiments/{name}/status": permOperate,
	"POST /api/v1/experiments/{name}/kill":   permOperate,
	"POST /api/v1/experiments/{name}/unkill": permOperate,
	"POST /api/v1/toggles/{name}/kill":       permOperate,
	"POST /api/v1/toggles/{name}/unkill":     permOperate,
	"POST /api/v1/cloud-agents/kill":         permOperate, // cancel cloud tasks; dry run by default (ADR-0034)

	"POST /api/v1/requests/{id}/approve": permApprove,
	"POST /api/v1/requests/{id}/deny":    permApprove,
	// Approval rules (ADR-0030) narrow this further to their groups, in the handler.
	"POST /api/v1/rollouts/{name}/approve": permApprove,

	"GET /api/v1/audit": permAudit,
	// The session ledger (ADR-0031) is per-person activity stored in the audit
	// chain: read under the audit permission, never read alone.
	"GET /api/v1/sessions":      permAudit,
	"GET /api/v1/sessions/{id}": permAudit,

	"POST /api/v1/devices/{id}/revoke":        permAdmin,
	"POST /api/v1/users/{id}/revoke-sessions": permAdmin,
	"POST /api/v1/users/erase":                permAdmin, // GDPR erasure (ADR-0040); a person only, never themselves
	"POST /api/v1/users/erase/{id}/confirm":   permAdmin, // the second admin of every erasure (two-person rule)
	"GET /api/v1/users/erase/{id}":            permAdmin, // review a pending erasure before confirming it
	"POST /api/v1/toggles/{name}/propose":     permAdmin,
	"POST /api/v1/sessions":                   permAdmin, // ingest normalized session records (halo sessions import)
	"POST /api/v1/freeze":                     permAdmin, // incident freeze on/off (ADR-0030)
	"POST /api/v1/revocations":                permAdmin, // per-credential revocation (ADR-0026)
	"GET /api/v1/revocations":                 permAdmin,
	// Service-account tokens (ADR-0036): only a human session may create one
	// (checked in the handler); any admin principal may list and revoke.
	"POST /api/v1/service-tokens":             permAdmin,
	"GET /api/v1/service-tokens":              permAdmin,
	"POST /api/v1/service-tokens/{id}/revoke": permAdmin,
	"POST /api/v1/breakglass/unlock":          permAdmin, // a person only (requireHuman)
}

// rolesFor returns the roles groups hold under id, in Roles order: every
// role any of their grants (global or scoped, ADR-0037) carries.
func rolesFor(id policy.Identity, groups []string) []string {
	return grantRoles(id.Grants(policy.Subject{Groups: groups}))
}

// grantRoles is the distinct roles of gs, in Roles order (nil when none).
func grantRoles(gs []policy.Grant) []string {
	var out []string
	for _, r := range Roles {
		if slices.ContainsFunc(gs, func(g policy.Grant) bool { return g.Role == r }) {
			out = append(out, r)
		}
	}
	return out
}

// globalGrants is one global grant per role: what a role meant before
// ADR-0037, and still means for identity.roles, adminGroups, the
// --dev-insecure-roles flag and break-glass.
func globalGrants(roles []string, source string) []policy.Grant {
	out := make([]policy.Grant, 0, len(roles))
	for _, r := range roles {
		out = append(out, policy.Grant{Role: r, Source: source})
	}
	return out
}

// roleGroups is every group any role or role binding maps to (policyGroups
// keeps these in the session).
func roleGroups(id policy.Identity) []string {
	r := id.Roles
	return slices.Concat(id.AdminGroups, r.Viewer, r.Operator, r.Approver, r.Auditor, r.Admin, id.RoleBindingGroups())
}

// validRoles rejects unknown role names (the --dev-insecure-roles flag).
func validRoles(roles []string) error {
	for _, r := range roles {
		if !slices.Contains(Roles, r) {
			return fmt.Errorf("unknown role %q (want one of %s)", r, strings.Join(Roles, ", "))
		}
	}
	return nil
}

// can reports whether p holds x over any scope: the route gate. Whether the
// resource is inside that scope is the second check (authorizeScope).
func (p Principal) can(x perm) bool {
	if x == permSession {
		return true
	}
	return slices.ContainsFunc(p.Bindings, func(g policy.Grant) bool { return slices.Contains(rolePerms[g.Role], x) })
}

// permissions lists what p may do, for the console to hide what it cannot.
func (p Principal) permissions() []string {
	out := []string{}
	for _, x := range []perm{permRead, permOperate, permApprove, permAudit, permAdmin} {
		if p.can(x) {
			out = append(out, string(x))
		}
	}
	return out
}

// route registers a session-authenticated handler under the permission
// routePerms names for pattern; a pattern with no entry denies everyone.
func (s *Server) route(m *routeMux, pattern string, next authedHandler) {
	need, mapped := routePerms[pattern]
	m.guarded = append(m.guarded, pattern)
	m.HandleFunc(pattern, s.user(func(w http.ResponseWriter, r *http.Request, p Principal) {
		if !mapped {
			s.cfg.Log.Error("route has no routePerms entry; denying", "route", pattern)
			s.deny(w, r, p, pattern, "unmapped")
			return
		}
		if !p.can(need) {
			s.deny(w, r, p, pattern, need)
			return
		}
		r, ok := s.authorizeScope(w, r, p, pattern, need)
		if !ok {
			return
		}
		next(w, r, p)
	}))
}

// deny answers 403 and audits the attempt. Best effort: the request is refused
// either way, and failing it with 500 on an audit error would hide the 403.
func (s *Server) deny(w http.ResponseWriter, r *http.Request, p Principal, route string, need perm) {
	s.metrics.deny(route)
	s.Audit(r.Context(), p.ID, "authz.deny", r.URL.Path, map[string]string{
		"route": route, "method": r.Method, "need": string(need), "roles": strings.Join(p.Roles, ","),
	})
	apiErr(w, http.StatusForbidden, string(need)+" permission required")
}

// denyScope answers 403 when p holds need but not over the resource
// (ADR-0037), and audits it as authz.deny with why ("global", "unknown",
// "out of scope"), the resource's scope when known and p's bindings. The
// answer is the same whether the resource is out of scope or does not
// exist, so a scoped caller cannot probe for names outside their scope.
func (s *Server) denyScope(w http.ResponseWriter, r *http.Request, p Principal, route string, need perm, why string, res *policy.Resource) {
	s.metrics.deny(route)
	d := map[string]string{
		"route": route, "method": r.Method, "need": string(need), "roles": strings.Join(p.Roles, ","),
		"scope": why, "bindings": grantSummary(p.Bindings),
	}
	if res != nil {
		d["resource"] = resourceString(*res)
	}
	if p.OnBehalfOf != "" {
		d["onBehalfOf"] = p.OnBehalfOf
	}
	s.Audit(r.Context(), p.ID, "authz.deny", r.URL.Path, d)
	msg := string(need) + " permission required for this resource: your role bindings do not cover it"
	if why == scopeWhyGlobal {
		msg = string(need) + " permission required with a global role binding: this route is not scoped to rings or units"
	}
	apiErr(w, http.StatusForbidden, msg)
}

// requireHuman refuses (403, audited as authz.deny with need "human") a
// service-account token or break-glass caller: filing, approving and denying
// access requests and approving rollout steps are decisions by and about
// people, and a person must not be able to count twice, or approve their
// own change, through a credential they minted (ADR-0036).
func (s *Server) requireHuman(w http.ResponseWriter, r *http.Request, p Principal, route string) bool {
	if p.Kind == "" {
		return true
	}
	s.metrics.deny(route)
	d := map[string]string{"route": route, "method": r.Method, "need": "human", "kind": p.Kind}
	if p.OnBehalfOf != "" {
		d["onBehalfOf"] = p.OnBehalfOf
	}
	s.Audit(r.Context(), p.ID, "authz.deny", r.URL.Path, d)
	apiErr(w, http.StatusForbidden, "this decision needs a person signed in to the console: a "+p.Kind+" cannot file, approve or deny requests or approve rollout steps")
	return false
}

// routeMux records every registered pattern, and which went through s.route,
// so tests can check routePerms against what is actually served and enforced.
type routeMux struct {
	*http.ServeMux
	patterns, guarded []string
}

func (m *routeMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.HandleFunc(pattern, h)
}
