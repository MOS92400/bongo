package config

import (
	"bytes"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// This file generates docs/configuration.md and pins the facts the reference
// states for every key: a doc comment, a known default, a reload class and a
// validation story. It reuses configLeaves and keyClasses from diff_test.go
// and diff.go, which is why the generator is a test and not a separate
// program: a main package can import neither.
//
//	make config-doc
//
// runs this file with -update-config-doc and rewrites the document.

var updateConfigDoc = flag.Bool("update-config-doc", false, "rewrite docs/configuration.md from the Config structs")

const configDocPath = "../../docs/configuration.md"

// experimentalKeys exist only for the incomplete edge and agent roles
// (docs/design/roles.md). The reference marks them and docs/compatibility.md
// leaves them out of the 1.x promise.
var experimentalKeys = []string{
	"server.agents",
	"agent_server.address",
	"agent_server.enabled",
	"agent_server.port",
	"agent_server.tls.cert_file",
	"agent_server.tls.key_file",
	"agent_server.tls.ca_file",
}

// hostDependentDefaults replaces defaults that differ per machine with fixed
// text, so the document is the same everywhere.
var hostDependentDefaults = map[string]string{
	"server.name": "the host name",
}

// documentedDefaults states the default of keys whose reflected value is not
// the whole story: a zero that means "derived" or "unlimited", a block that is
// absent from Defaults(), and every key of a repeated block. Numeric keys at
// zero must have an entry here; a bool, string or list at its zero value is
// rendered as false or empty.
var documentedDefaults = map[string]string{
	"agent_server.address":                  "empty",
	"agent_server.port":                     "0 (8400)",
	"agent_server.tls.ca_file":              "empty",
	"agent_server.tls.cert_file":            "empty",
	"agent_server.tls.key_file":             "empty",
	"antispam.dnsbl.cache_ttl":              "\"10m\" when unset",
	"antispam.dnsbl.timeout":                "\"5s\" when unset",
	"antispam.dnsbl.zone.name":              "required for each zone",
	"antispam.dnsbl.zone.weight":            "0 (0.25)",
	"antispam.rspamd.learn_url":             "\"http://localhost:11334\" when unset",
	"antispam.rspamd.timeout":               "\"30s\" when unset",
	"antispam.spamassassin.host":            "\"localhost\" when unset",
	"antispam.spamassassin.port":            "0 (783)",
	"antispam.spamassassin.threshold":       "0 (5.0)",
	"antispam.spamassassin.timeout":         "\"30s\" when unset",
	"antivirus.clamav.on_failure":           "\"quarantine\" when unset",
	"auth.ldap.admin_group":                 "empty",
	"auth.ldap.bind_dn":                     "empty",
	"auth.ldap.ca_file":                     "empty",
	"auth.ldap.connect_timeout":             "\"5s\" when unset",
	"auth.ldap.display_name_attribute":      "\"displayName\" when unset",
	"auth.ldap.group_member_attribute":      "\"member\" when unset",
	"auth.ldap.mail_attribute":              "\"mail\" when unset",
	"auth.ldap.request_timeout":             "\"10s\" when unset",
	"auth.ldap.url":                         "empty",
	"auth.ldap.user_base":                   "empty",
	"auth.ldap.user_filter":                 "\"(objectClass=person)\" when unset",
	"cluster.bind_addr":                     "empty (derived from server.advertise_addr or server.bind_addr)",
	"cluster.join":                          "empty",
	"cluster.raft.trailing_logs":            "0 (raft's own 10240)",
	"cluster.tls.ca_file":                   "empty",
	"cluster.tls.cert_file":                 "empty",
	"cluster.tls.key_file":                  "empty",
	"ldap_directory.idle_timeout":           "\"5m\" when unset",
	"ldap_directory.max_connections":        "0 (200)",
	"ldap_directory.max_connections_per_ip": "0 (50)",
	"ldap_directory.port":                   "0 (636; 10636 in dev)",
	"ldap_directory.request_timeout":        "\"10s\" when unset",
	"ldap_directory.requests_per_second":    "0 (10)",
	"ldap_directory.size_limit":             "0 (100)",
	"ldap_directory.starttls_port":          "0 (no listener)",
	"limits.auth_concurrency":               "0 (GOMAXPROCS)",
	"limits.auth_wait":                      "\"3s\" when unset",
	"limits.tls_handshake_concurrency":      "0 (2 x GOMAXPROCS)",
	"limits.tls_handshake_wait":             "\"3s\" when unset",
	"pipeline.retry.initial_backoff":        "\"30s\" when unset",
	"pipeline.retry.max_age":                "\"24h\" when unset",
	"pipeline.retry.max_attempts":           "0 (10)",
	"pipeline.retry.max_backoff":            "\"30m\" when unset",
	"pipeline.stage.backend":                "\"builtin\" for antispam; empty for the others",
	"pipeline.stage.enabled":                "true for antispam, attachment_policy and rules; false for antivirus",
	"pipeline.stage.name":                   "antispam, antivirus, attachment_policy, rules, in that order",
	"queue.concurrency":                     "0 (5)",
	"queue.delay_warning_after":             "\"4h\" when unset",
	"queue.max_lifetime":                    "\"5d\" when unset",
	"queue.max_retry_interval":              "\"1h\" when unset",
	"server.advertise_addr":                 "empty (server.bind_addr)",
	"server.agents":                         "empty",
	"server.trusted_proxies":                "empty",
	"server.update_check_url":               "\"https://update.bongo-project.org/v1/check\" when unset",
	"smtp.dkim.domain":                      "empty",
	"smtp.dkim.private_key_file":            "empty",
	"smtp.greylisting.delay":                "\"5m\" when unset",
	"smtp.greylisting.pass_lifetime":        "\"864h\" when unset",
	"smtp.greylisting.retry_window":         "\"4h\" when unset",
	"smtp.hostname":                         "empty",
	"smtp.postmaster_account":               "empty",
	"smtp.relay.dnssec_resolver":            "empty",
	"smtp.relay.host":                       "empty",
	"smtp.tls.ca_file":                      "empty",
	"smtp.tls.cert_file":                    "empty",
	"smtp.tls.key_file":                     "empty",
	"smtp.trusted_networks":                 "empty",
	"storage.blob_gc":                       "\"off\" when unset",
	"storage.pebble.wal_dir":                "empty",
	"telemetry.log.components":              "empty",
	"telemetry.log.file":                    "empty",
	"telemetry.log.max_age_days":            "0 (30)",
	"telemetry.log.max_backups":             "0 (5)",
	"telemetry.log.max_size_mb":             "0 (50)",
	"web.client_ca":                         "empty",
	"web.http_redirect_port":                "0 (port 80)",
	"web.tls.acme.directory_url":            "\"https://acme-v02.api.letsencrypt.org/directory\" when unset",
	"web.tls.acme.domains":                  "empty",
	"web.tls.acme.email":                    "empty",
	"web.tls.ca_file":                       "empty",
	"web.tls.cert_file":                     "empty",
	"web.tls.key_file":                      "empty",
}

// keyValidation covers the keys Validate does not reject a bad value for when
// the key is set on its own (TestEveryKeyHasValidationOrReason finds those by
// probing). Each entry is "any value valid: <reason>", "validated: <where>"
// (the check is conditional or lives outside Config.Validate) or
// "unvalidated: <gap>" (a bad value is accepted or silently replaced; each is
// reported for the 1.x config work, not fixed here).
// A key the probe proves validated needs no entry, and an entry for such a key
// is stale.
var keyValidation = map[string]string{
	"server.name":                                   "validated: Validate, for role \"agent\" only (it names the agent)",
	"server.datacenter":                             "any value valid: a free label; nothing reads it today",
	"server.agents":                                 "validated: Validate, for role \"agent\" only",
	"server.update_check":                           "any value valid: a switch; both values are supported settings",
	"cluster.raft.data_dir":                         "any value valid: nothing reads it today (reload class noop)",
	"cluster.raft.snapshot_threshold":               "unvalidated: a zero or negative value is passed to raft unchecked",
	"cluster.raft.snapshot_interval":                "unvalidated: an unparsable value silently falls back to 120s",
	"cluster.raft.trailing_logs":                    "validated: RaftConfig.Validate requires it below snapshot_threshold; a negative value is not refused",
	"cluster.gossip.encryption_key":                 "validated: at startup by NewGossipNode (base64, 16, 24 or 32 bytes), and Validate requires it with cluster.join",
	"cluster.tls.cert_file":                         "validated: Validate requires all three with cluster.join; the files are loaded at startup",
	"cluster.tls.key_file":                          "validated: Validate requires all three with cluster.join; the files are loaded at startup",
	"cluster.tls.ca_file":                           "validated: Validate requires all three with cluster.join; the files are loaded at startup",
	"storage.data_dir":                              "validated: at startup, when the store opens",
	"storage.pebble.wal_dir":                        "any value valid: nothing reads it today (reload class noop)",
	"storage.attachment_dedup_min_size":             "unvalidated: an unparsable size silently falls back to 32KB",
	"storage.compress_blobs":                        "any value valid: a switch; both values are supported settings",
	"storage.blob_gc":                               "unvalidated: an unrecognised mode silently means off (BlobGCMode)",
	"smtp.enabled":                                  "any value valid: a switch; both values are supported settings",
	"smtp.hostname":                                 "any value valid: a free host name; an unqualified one is ignored for the HELO name",
	"smtp.proxy_protocol":                           "validated: Validate refuses it without server.trusted_proxies",
	"smtp.tls.cert_file":                            "validated: the pair is loaded at startup and a bad pair stops the server",
	"smtp.tls.key_file":                             "validated: the pair is loaded at startup and a bad pair stops the server",
	"smtp.tls.ca_file":                              "any value valid: nothing reads it today (reload class noop)",
	"smtp.limits.max_message_size":                  "unvalidated: an unparsable size is not refused at load",
	"smtp.limits.max_recipients":                    "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"smtp.limits.max_connections":                   "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"smtp.limits.flood_threshold":                   "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"smtp.limits.messages_per_minute":               "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"smtp.limits.max_connections_per_ip":            "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"smtp.limits.outbound_messages_per_minute":      "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"smtp.limits.outbound_recipients_per_hour":      "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"smtp.limits.send_as_verify_max_per_hour":       "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"smtp.relay.enabled":                            "any value valid: a switch; both values are supported settings",
	"smtp.relay.host":                               "unvalidated: host:port is not checked; a bad value fails each delivery",
	"smtp.relay.username":                           "any value valid: a free credential",
	"smtp.relay.password":                           "any value valid: a free credential",
	"smtp.relay.allow_insecure_auth":                "any value valid: a switch; both values are supported settings",
	"smtp.relay.mta_sts_enabled":                    "any value valid: a switch; both values are supported settings",
	"smtp.relay.dane_enabled":                       "any value valid: a switch; both values are supported settings",
	"smtp.relay.dnssec_resolver":                    "unvalidated: host:port is not checked",
	"smtp.dkim.selector":                            "any value valid: a free label",
	"smtp.dkim.domain":                              "any value valid: a free domain name",
	"smtp.dkim.private_key_file":                    "validated: the key is read at startup and an unreadable one is an error",
	"smtp.greylisting.enabled":                      "any value valid: a switch; both values are supported settings",
	"imap.enabled":                                  "any value valid: a switch; both values are supported settings",
	"imap.proxy_protocol":                           "validated: Validate refuses it without server.trusted_proxies",
	"imap.max_connections":                          "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"imap.max_connections_per_ip":                   "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"pop3.enabled":                                  "any value valid: a switch; both values are supported settings",
	"pop3.proxy_protocol":                           "validated: Validate refuses it without server.trusted_proxies",
	"pop3.max_connections":                          "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"pop3.max_connections_per_ip":                   "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"web.enabled":                                   "any value valid: nothing reads it today (reload class noop)",
	"web.session_secret":                            "validated: at startup and reload (validateSessionSecret): required outside dev, at least 32 bytes",
	"web.tls.cert_file":                             "validated: the pair is loaded at startup and a bad pair stops the server",
	"web.tls.key_file":                              "validated: the pair is loaded at startup and a bad pair stops the server",
	"web.tls.ca_file":                               "any value valid: nothing reads it today (reload class noop)",
	"web.tls.acme.enabled":                          "validated: validateACME, only while web.tls.acme.enabled is set",
	"web.tls.acme.email":                            "validated: validateACME, only while web.tls.acme.enabled is set",
	"web.tls.acme.domains":                          "validated: validateACME, only while web.tls.acme.enabled is set",
	"web.tls.acme.directory_url":                    "unvalidated: not checked; a bad URL fails when the certificate is requested",
	"web.https_redirect":                            "any value valid: a switch; both values are supported settings",
	"web.http_redirect_port":                        "validated: validateListenerPorts, while the redirect listener is on",
	"web.plain_http":                                "any value valid: a switch; both values are supported settings",
	"web.behind_tls_proxy":                          "any value valid: a switch; both values are supported settings",
	"caldav.enabled":                                "any value valid: nothing reads it today (reload class noop)",
	"calendar.subscriptions.allow_private_networks": "any value valid: a switch; both values are supported settings",
	"fetch.allow_private_networks":                  "any value valid: a switch; both values are supported settings",
	"antispam.builtin.enabled":                      "any value valid: a switch; both values are supported settings",
	"antispam.builtin.threshold":                    "validated: SpamThresholds.Validate, run by the agent at startup and reload",
	"antispam.builtin.high_threshold":               "validated: SpamThresholds.Validate, run by the agent at startup and reload",
	"antispam.rspamd.enabled":                       "any value valid: a switch; both values are supported settings",
	"antispam.rspamd.url":                           "unvalidated: not parsed until the first scan",
	"antispam.rspamd.learn_enabled":                 "any value valid: a switch; both values are supported settings",
	"antispam.spamassassin.enabled":                 "any value valid: a switch; both values are supported settings",
	"antispam.spamassassin.host":                    "unvalidated: not checked; a bad host fails each scan",
	"antispam.spamassassin.port":                    "unvalidated: not checked; an out-of-range value fails each scan",
	"antispam.spamassassin.timeout":                 "unvalidated: an unparsable duration silently falls back to 30s",
	"antispam.spamassassin.threshold":               "unvalidated: zero or below silently falls back to 5.0",
	"antispam.dnsbl.enabled":                        "any value valid: a switch; both values are supported settings",
	"antispam.dnsbl.timeout":                        "validated: DNSBLConfig.Validate, which the agent runs at startup and reload; Config.Validate does not",
	"antispam.dnsbl.cache_ttl":                      "validated: DNSBLConfig.Validate, which the agent runs at startup and reload; Config.Validate does not",
	"antispam.dnsbl.zone.name":                      "validated: DNSBLConfig.Validate, which the agent runs at startup and reload; Config.Validate does not",
	"antispam.dnsbl.zone.weight":                    "validated: DNSBLConfig.Validate, which the agent runs at startup and reload; Config.Validate does not",
	"antispam.dmarc_disabled":                       "any value valid: a switch; both values are supported settings",
	"antispam.dmarc_monitor_only":                   "any value valid: a switch; both values are supported settings",
	"antivirus.clamav.enabled":                      "any value valid: a switch; both values are supported settings",
	"antivirus.clamav.socket":                       "unvalidated: a path; an unreachable socket is only found when a scan runs",
	"pipeline.workers":                              "unvalidated: PipelineConfig.Validate exists but neither startup nor reload calls it",
	"pipeline.poll_interval":                        "unvalidated: an unparsable duration silently falls back to the default",
	"pipeline.max_incoming":                         "unvalidated: PipelineConfig.Validate exists but neither startup nor reload calls it",
	"pipeline.forward_max_per_hour":                 "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"pipeline.forward_verify_max_per_hour":          "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"pipeline.stage.name":                           "unvalidated: PipelineConfig.Validate exists but neither startup nor reload calls it",
	"pipeline.stage.enabled":                        "any value valid: a switch; both values are supported settings",
	"pipeline.stage.backend":                        "unvalidated: PipelineConfig.Validate exists but neither startup nor reload calls it",
	"queue.poll_interval":                           "unvalidated: an unparsable duration silently falls back to 5s",
	"queue.bounce_copy_postmaster":                  "any value valid: a switch; both values are supported settings",
	"telemetry.prometheus.enabled":                  "any value valid: nothing reads it today (reload class noop)",
	"telemetry.prometheus.port":                     "any value valid: nothing reads it today (reload class noop)",
	"telemetry.log.level":                           "unvalidated: an unknown level silently means info",
	"telemetry.log.format":                          "unvalidated: any value other than \"text\" silently means json",
	"telemetry.log.components":                      "validated: validateComponents refuses an unknown component or level",
	"telemetry.log.file":                            "any value valid: a path; whether it exists is only known when the server opens it",
	"telemetry.log.max_size_mb":                     "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"telemetry.log.max_backups":                     "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"telemetry.log.max_age_days":                    "any value valid: zero or below is a documented setting (disables the limit or takes the default)",
	"telemetry.log.compress":                        "any value valid: a switch; both values are supported settings",
	"telemetry.pprof":                               "any value valid: a switch; both values are supported settings",
	"agent_server.address":                          "validated: Validate, for role \"agent\" only",
	"agent_server.enabled":                          "validated: validateAgentRegistration, for role \"server\" only",
	"agent_server.tls.cert_file":                    "validated: validateAgentRegistration and Validate require all three when agent_server is enabled or role is \"agent\"",
	"agent_server.tls.key_file":                     "validated: validateAgentRegistration and Validate require all three when agent_server is enabled or role is \"agent\"",
	"agent_server.tls.ca_file":                      "validated: validateAgentRegistration and Validate require all three when agent_server is enabled or role is \"agent\"",
	"ldap_directory.enabled":                        "validated: validateLDAPDirectory (role must be server or dev)",
	"ldap_directory.port":                           "validated: validateLDAPDirectory, only while ldap_directory.enabled is set",
	"ldap_directory.starttls_port":                  "validated: validateLDAPDirectory, only while ldap_directory.enabled is set",
	"ldap_directory.size_limit":                     "validated: validateLDAPDirectory, only while ldap_directory.enabled is set",
	"ldap_directory.max_connections":                "validated: validateLDAPDirectory, only while ldap_directory.enabled is set",
	"ldap_directory.max_connections_per_ip":         "validated: validateLDAPDirectory, only while ldap_directory.enabled is set",
	"ldap_directory.requests_per_second":            "validated: validateLDAPDirectory, only while ldap_directory.enabled is set",
	"ldap_directory.idle_timeout":                   "validated: validateLDAPDirectory, only while ldap_directory.enabled is set",
	"ldap_directory.request_timeout":                "validated: validateLDAPDirectory, only while ldap_directory.enabled is set",
}

// leafInfo is everything the reference says about one key.
type leafInfo struct {
	Path    string
	Type    string
	Default string
	Class   string
	Doc     string
}

// parseFieldDocs maps struct type name and field name to the field's comment
// in the non-test files of the package.
func parseFieldDocs(t *testing.T) map[string]map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]map[string]string{}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				return true
			}
			for _, f := range st.Fields.List {
				text := f.Doc.Text()
				if text == "" {
					text = f.Comment.Text()
				}
				for _, id := range f.Names {
					if docs[ts.Name.Name] == nil {
						docs[ts.Name.Name] = map[string]string{}
					}
					docs[ts.Name.Name][id.Name] = collapseSpace(text)
				}
			}
			return true
		})
	}
	return docs
}

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// resolveLeaf follows an hcl path from Config and returns the owning struct
// type, the field, and whether the path crosses a pointer block that is nil
// in def (absent) or a repeated block (so def holds no value for it).
func resolveLeaf(path string, def *Config) (owner reflect.Type, f reflect.StructField, val reflect.Value, absent, repeated bool) {
	v := reflect.ValueOf(def).Elem()
	for _, part := range strings.Split(path, ".") {
		owner = v.Type()
		found := false
		for i := range owner.NumField() {
			if hclName(owner.Field(i)) != part {
				continue
			}
			f, found = owner.Field(i), true
			val = v.Field(i)
			break
		}
		if !found {
			panic("no field " + part + " in " + path)
		}
		switch {
		case val.Kind() == reflect.Pointer && val.Type().Elem().Kind() == reflect.Struct:
			if val.IsNil() {
				absent = true
				val = reflect.New(val.Type().Elem()).Elem()
			} else {
				val = val.Elem()
			}
		case val.Kind() == reflect.Slice && val.Type().Elem().Kind() == reflect.Struct:
			repeated = true
			val = reflect.New(val.Type().Elem()).Elem()
		}
		v = val
	}
	return owner, f, val, absent, repeated
}

func typeLabel(t reflect.Type) string {
	switch {
	case t.Kind() == reflect.Slice:
		return "list of strings"
	case t.Kind() == reflect.Map:
		return "map of strings"
	case t.Kind() == reflect.Float64:
		return "number"
	default:
		return t.Kind().String()
	}
}

// renderDefault returns the default text and whether the zero value was all
// there was to go on for a key that needs a statement.
func renderDefault(val reflect.Value) (text string, zeroNumeric bool) {
	switch val.Kind() {
	case reflect.String:
		if val.String() == "" {
			return "empty", false
		}
		return strconv.Quote(val.String()), false
	case reflect.Bool:
		return strconv.FormatBool(val.Bool()), false
	case reflect.Int:
		return strconv.FormatInt(val.Int(), 10), val.Int() == 0
	case reflect.Float64:
		return strconv.FormatFloat(val.Float(), 'g', -1, 64), val.Float() == 0
	case reflect.Slice:
		if val.Len() == 0 {
			return "empty", false
		}
		parts := make([]string, val.Len())
		for i := range parts {
			parts[i] = strconv.Quote(val.Index(i).String())
		}
		return strings.Join(parts, ", "), false
	case reflect.Map:
		if val.Len() == 0 {
			return "empty", false
		}
		keys := val.MapKeys()
		slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(a.String(), b.String()) })
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k.String() + "=" + val.MapIndex(k).String()
		}
		return strings.Join(parts, ", "), false
	}
	return "", false
}

// buildLeafInfos collects the reference facts for every leaf, reporting every
// gap through t.Errorf.
func buildLeafInfos(t *testing.T) []leafInfo {
	t.Helper()
	docs := parseFieldDocs(t)
	def := Defaults()
	var infos []leafInfo
	for _, path := range configLeaves(t) {
		owner, f, val, absent, repeated := resolveLeaf(path, def)
		info := leafInfo{Path: path, Type: typeLabel(f.Type)}
		info.Doc = docs[owner.Name()][f.Name]
		if info.Doc == "" {
			t.Errorf("config key %q (%s.%s) has no doc comment", path, owner.Name(), f.Name)
		}

		kc := keyClasses[path]
		info.Class = kc.Class.String()
		if kc.Secret {
			info.Class += ", secret"
		}

		text, zeroNumeric := renderDefault(val)
		documented, hasDoc := documentedDefaults[path]
		switch {
		case kc.Secret:
			info.Default = "(secret, no default)"
		case hostDependentDefaults[path] != "":
			info.Default = hostDependentDefaults[path]
		case hasDoc:
			info.Default = documented
		case repeated || absent && val.Kind() != reflect.Bool || zeroNumeric || text == "empty":
			t.Errorf("config key %q has no default Defaults() can show; say what it is in documentedDefaults", path)
		default:
			info.Default = text
		}
		if hasDoc && (kc.Secret || hostDependentDefaults[path] != "") {
			t.Errorf("documentedDefaults has an entry for %q, whose default is rendered by rule", path)
		}
		infos = append(infos, info)
	}
	for k := range documentedDefaults {
		if _, ok := keyClasses[k]; !ok {
			t.Errorf("documentedDefaults has stale entry %q", k)
		}
	}
	for k := range hostDependentDefaults {
		if _, ok := keyClasses[k]; !ok {
			t.Errorf("hostDependentDefaults has stale entry %q", k)
		}
	}
	for _, k := range experimentalKeys {
		if _, ok := keyClasses[k]; !ok {
			t.Errorf("experimentalKeys has stale entry %q", k)
		}
	}
	for _, d := range deprecatedKeys {
		if _, ok := keyClasses[d.Key]; !ok && !isBlockPath(keyClasses, d.Key) {
			t.Errorf("deprecatedKeys has stale entry %q", d.Key)
		}
	}
	return infos
}

// renderReference writes the document for infos.
func renderReference(infos []leafInfo) []byte {
	var b bytes.Buffer
	b.WriteString("# Configuration reference\n\n")
	b.WriteString("<!-- Generated by `make config-doc` from internal/config. Do not edit. -->\n\n")
	b.WriteString("Every key of the HCL configuration file, with its type, default, reload class and\n")
	b.WriteString("description. A key is read from, in order of precedence, a command-line flag, a\n")
	b.WriteString("`BONGO_*` environment variable (a few keys only), the file, then the default\n")
	b.WriteString("shown here. See [`install.md`](install.md) for how the file is found,\n")
	b.WriteString("[`config-reload.md`](config-reload.md) for what reloading does, and\n")
	b.WriteString("[`deploy/bongo.example.hcl`](../deploy/bongo.example.hcl) for an annotated file.\n\n")
	b.WriteString("The reload class is `hot` (applied by a reload), `restart` (read once at\n")
	b.WriteString("startup) or `noop` (read by nothing today). A key marked `secret` is never\n")
	b.WriteString("logged and its default is never shown. A key marked experimental belongs to the\n")
	b.WriteString("incomplete edge and agent roles ([`design/roles.md`](design/roles.md)) and is\n")
	b.WriteString("outside the 1.x promise in [`compatibility.md`](compatibility.md). A deprecated key\n")
	b.WriteString("says since which version and what replaces it; run `bongo config check` to find\n")
	b.WriteString("deprecated keys in your file.\n")

	section := ""
	for _, in := range infos {
		block, _, _ := strings.Cut(in.Path, ".")
		if block != section {
			section = block
			fmt.Fprintf(&b, "\n## %s\n\n| Key | Type | Default | Reload | Status | Description |\n|---|---|---|---|---|---|\n", block)
		}
		status := "stable"
		if slices.Contains(experimentalKeys, in.Path) {
			status = "experimental"
		}
		for _, d := range deprecatedKeys {
			if in.Path == d.Key || strings.HasPrefix(in.Path, d.Key+".") {
				status += "; deprecated since " + d.Since + ", " + d.Advice() + "; removed no earlier than 2.0"
			}
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s |\n", in.Path, in.Type, cell(in.Default), in.Class, status, cell(in.Doc))
	}
	return b.Bytes()
}

// isBlockPath reports whether path is a prefix of a known leaf, so a
// deprecated labelled block can be named by its block path.
func isBlockPath[V any](leaves map[string]V, path string) bool {
	for k := range leaves {
		if strings.HasPrefix(k, path+".") {
			return true
		}
	}
	return false
}

func cell(s string) string {
	return strings.ReplaceAll(s, "|", `\|`)
}

func TestConfigReference(t *testing.T) {
	infos := buildLeafInfos(t)
	if t.Failed() {
		t.Fatal("the reference cannot be built; docs/configuration.md was left as it was")
	}
	want := renderReference(infos)
	if *updateConfigDoc {
		if err := os.WriteFile(configDocPath, want, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(configDocPath)
	if err != nil {
		t.Fatalf("reading %s: %v; run make config-doc", configDocPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("docs/configuration.md is out of date; run make config-doc")
	}
}

// probeBad sets the leaf at path to a value of the wrong shape for its kind
// and reports whether Validate then refuses the configuration. A bool or map
// has no such value and never counts as probed.
func probeBad(t *testing.T, base func() *Config, path string) bool {
	t.Helper()
	cfg := base()
	setLeafWith(t, reflect.ValueOf(cfg).Elem(), strings.Split(path, "."), func(fv reflect.Value) {
		switch fv.Kind() {
		case reflect.Int:
			fv.SetInt(-1)
		case reflect.Float64:
			fv.SetFloat(-1)
		case reflect.String:
			fv.SetString("\x01bad")
		case reflect.Slice:
			fv.Set(reflect.ValueOf([]string{"\x01bad"}))
		}
	})
	return cfg.Validate() != nil
}

func TestEveryKeyHasValidationOrReason(t *testing.T) {
	// The probe runs on the dev defaults and on a server-role node, because
	// some checks apply to one role only.
	bases := map[string]func() *Config{
		"dev": Defaults,
		"server": func() *Config {
			c := Defaults()
			c.Server.Role = "server"
			c.Server.BindAddr = "192.0.2.1"
			return c
		},
	}
	for name, base := range bases {
		if err := base().Validate(); err != nil {
			t.Fatalf("the %s base does not validate, so a probe proves nothing: %v", name, err)
		}
	}
	seen := map[string]bool{}
	for _, path := range configLeaves(t) {
		seen[path] = true
		entry, listed := keyValidation[path]
		probed := false
		for _, base := range bases {
			probed = probed || probeBad(t, base, path)
		}
		switch {
		case probed && listed:
			t.Errorf("keyValidation has stale entry %q: Validate already rejects a bad value", path)
		case probed:
		case !listed:
			t.Errorf("config key %q has no validation that rejects a bad value; add it to keyValidation as %q, %q or %q", path, "validated: <where>", "any value valid: <reason>", "unvalidated: <gap>")
		case !slices.ContainsFunc(validationPrefixes, func(p string) bool { return strings.HasPrefix(entry, p) }):
			t.Errorf("keyValidation[%q] must start with one of %q", path, validationPrefixes)
		case strings.TrimSpace(entry[strings.Index(entry, ": ")+2:]) == "":
			t.Errorf("keyValidation[%q] has no reason", path)
		}
	}
	for k := range keyValidation {
		if !seen[k] {
			t.Errorf("keyValidation has stale entry %q matching no Config leaf", k)
		}
	}
}

var validationPrefixes = []string{"validated: ", "any value valid: ", "unvalidated: "}

var docDefaultNumber = regexp.MustCompile(`(?i)\bdefaults?(?: to| is| of)? (\d+)\b`)

// A comment that states a numeric default must state the one Defaults() sets.
func TestDocCommentDefaultsMatchDefaults(t *testing.T) {
	docs := parseFieldDocs(t)
	def := Defaults()
	for _, path := range configLeaves(t) {
		owner, f, val, absent, repeated := resolveLeaf(path, def)
		if absent || repeated || val.Kind() != reflect.Int || val.Int() == 0 {
			continue
		}
		for _, m := range docDefaultNumber.FindAllStringSubmatch(docs[owner.Name()][f.Name], -1) {
			if m[1] != strconv.FormatInt(val.Int(), 10) {
				t.Errorf("%s: the comment says the default is %s but Defaults() sets %d", path, m[1], val.Int())
			}
		}
	}
}
