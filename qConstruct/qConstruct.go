package qConstruct

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/APRSCN/aprsutils"
	"github.com/APRSCN/aprsutils/parser"
)

// ConnectionType selects the ingress rules of the APRS-IS Q algorithm.
type ConnectionType int

const (
	// ConnectionDirectUDP identifies an authenticated datagram submission.
	ConnectionDirectUDP ConnectionType = iota
	// ConnectionUnverified selects unverified-login handling.
	ConnectionUnverified
	// ConnectionVerifiedClientOnly identifies a verified client-only listener.
	ConnectionVerifiedClientOnly
	// ConnectionVerified identifies a verified downstream stream.
	ConnectionVerified
	// ConnectionOutboundServer identifies traffic arriving on an uplink.
	ConnectionOutboundServer
	// ConnectionSendOnly identifies a send-only input such as an HTTP upload.
	ConnectionSendOnly
	// ConnectionClientOnly selects client-only path processing.
	ConnectionClientOnly
	// ConnectionCorePeer identifies traffic received from a core peer.
	ConnectionCorePeer
)

// QConfig supplies local identity, transport and loop detection policy.
type QConfig struct {
	ServerLogin    string
	ClientLogin    string
	ConnectionType ConnectionType
	EnableTrace    bool
	RemoteIP       string
	IsVerified     bool
	IsClientOnly   bool
	IsSendOnly     bool

	// QProtocolID is the accepted q-construct protocol id letter (the second
	// character of a "qXY" construct). Empty means "A".
	QProtocolID string
	// DisallowOtherProtocols, when true, drops packets whose q-construct uses a
	// protocol id different from QProtocolID.
	DisallowOtherProtocols bool
}

// TransitPolicy supplies optional server-side checks. Keeping the live
// lookup separate preserves the comparable, value-only QConfig API.
type TransitPolicy struct {
	// DisallowUnverified rejects unverified transit paths.
	DisallowUnverified bool
	// IsLocalLogin reports verified logins on other local connections.
	IsLocalLogin func(string) bool
}

// acceptedProtocolID returns the configured protocol id letter, defaulting to
// 'A'.
func (config *QConfig) acceptedProtocolID() byte {
	if config.QProtocolID == "" {
		return 'A'
	}
	return config.QProtocolID[0]
}

func (config *QConfig) q(typ byte) string {
	return string([]byte{'q', config.acceptedProtocolID(), typ})
}

// QResult contains a new routing path or a decision to discard the packet.
type QResult struct {
	Path       []string
	ShouldDrop bool
	DropReason string
	IsLoop     bool
}

// QConstruct applies ingress rules without changing the original packet.
// An invalid configuration returns an error. Inspect ShouldDrop and IsLoop
// before using the resulting path.
func QConstruct(p parser.Parsed, config *QConfig) (QResult, error) {
	return QConstructWithPolicy(p, config, TransitPolicy{})
}

// QConstructWithPolicy applies QConstruct with optional checks for
// unverified traffic and loops through other local logins.
func QConstructWithPolicy(p parser.Parsed, config *QConfig, policy TransitPolicy) (QResult, error) {
	if config == nil || !aprsutils.ValidateCallsign(config.ServerLogin) {
		return QResult{}, fmt.Errorf("Q config requires a server login")
	}
	if len(config.QProtocolID) > 1 || (config.QProtocolID != "" && (config.QProtocolID[0] < 'A' || config.QProtocolID[0] > 'Z')) {
		return QResult{}, fmt.Errorf("Q protocol ID must be one uppercase letter")
	}
	if config.ConnectionType < ConnectionDirectUDP || config.ConnectionType > ConnectionCorePeer {
		return QResult{}, fmt.Errorf("unknown Q connection type")
	}
	result := &QResult{
		Path: make([]string, len(p.Path)),
	}
	copy(result.Path, p.Path)

	// Apply initial processing for all packets
	result.applyInitialProcessing(p, config)

	// Direct submissions and locally originated packets replace the received
	// Q path before transit-loop checks, as in aprsc's inbound processing.
	if config.ConnectionType == ConnectionDirectUDP {
		result.processDirectUDP(config)
		return *result, nil
	}
	if config.ConnectionType == ConnectionUnverified {
		result.processUnverified(config, p.From)
		return *result, nil
	}
	if config.ConnectionType == ConnectionSendOnly {
		if !result.checkForLoopsBeforeProcessing(config, p.From, policy) {
			result.processSendOnly(config, p.From)
		}
		return *result, nil
	}
	if config.ConnectionType != ConnectionOutboundServer && config.ConnectionType != ConnectionCorePeer && config.IsVerified && strings.EqualFold(p.From, config.ClientLogin) &&
		(config.ConnectionType == ConnectionVerifiedClientOnly || !result.hasQType('I')) {
		result.Path = []string{"TCPIP*", config.q('C'), config.ServerLogin}
		return *result, nil
	}

	// Check loop before all qConstruct
	if result.checkForLoopsBeforeProcessing(config, p.From, policy) {
		return *result, nil
	}

	// Process based on connection type
	switch config.ConnectionType {
	case ConnectionVerifiedClientOnly:
		result.processVerifiedClientOnly(config, p.From)
	case ConnectionVerified, ConnectionClientOnly:
		result.processStandardConnection(config, p.From)
	case ConnectionOutboundServer:
		result.processOutboundServer(config)
	case ConnectionCorePeer:
		if !result.hasQConstruct() {
			result.ShouldDrop = true
			result.DropReason = "core peer packet has no Q construct"
		}
	}

	// Apply final processing for all packets with q constructs
	result.applyFinalProcessing(config)

	return *result, nil
}

// applyInitialProcessing inits to processing packet
func (r *QResult) applyInitialProcessing(p parser.Parsed, config *QConfig) {
	// Remove q construct if it's last in path with no call following
	if len(r.Path) > 0 {
		lastElement := r.Path[len(r.Path)-1]
		if strings.HasPrefix(lastElement, "q") && len(lastElement) == 3 {
			// q construct with no following call - remove it
			r.Path = r.Path[:len(r.Path)-1]
		}
	}

	// If no q construct and packet from logged-in station, ensure a single
	// TCPIP*/TCPXX* marker is present (never duplicate). The originated-by-client
	// path replacement is handled later.
	if !r.hasQConstruct() && strings.EqualFold(p.From, config.ClientLogin) && !r.hasTCPIPPath() {
		if config.IsVerified {
			r.Path = append(r.Path, "TCPIP*")
		} else {
			r.Path = append(r.Path, "TCPXX*")
		}
	}
}

// checkForLoopsBeforeProcessing checks loop before all qConstruct
func (r *QResult) checkForLoopsBeforeProcessing(config *QConfig, fromCall string, policy TransitPolicy) bool {
	// Drop packets using a different q-construct protocol id when configured to
	// keep a single network identifier.
	if config.DisallowOtherProtocols {
		if q := r.existingQConstruct(); q != "" {
			if q[1] != config.acceptedProtocolID() {
				r.ShouldDrop = true
				r.DropReason = "q construct uses a disallowed protocol id"
				return true
			}
		}
	}

	// Check for qAZ construct
	if q := r.existingQConstruct(); q != "" && q[2] == 'Z' {
		r.ShouldDrop = true
		r.DropReason = "qAZ construct - server-client command packet"
		return true
	}

	idx := r.findQConstructIndex()
	if idx >= 0 {
		// A server may claim local origination only on a bare TCPIP* path
		if r.Path[idx][2] == 'C' && (idx != 1 || r.Path[0] != "TCPIP*") {
			r.ShouldDrop = true
			r.DropReason = "invalid path before q construct for local origination"
			return true
		}
		for i, call := range r.Path[idx+1:] {
			if r.Path[idx][2] == 'U' && call == fromCall {
				r.ShouldDrop = true
				r.DropReason = "qAU path contains packet source"
				return true
			}
			if !aprsutils.ValidateQIdentifier(call) {
				r.ShouldDrop = true
				r.DropReason = "invalid identifier after Q construct"
				return true
			}
			if strings.EqualFold(call, config.ClientLogin) {
				if config.ConnectionType != ConnectionOutboundServer && config.ConnectionType != ConnectionCorePeer && i != len(r.Path[idx+1:])-1 {
					r.ShouldDrop = true
					r.IsLoop = true
					r.DropReason = "login is not last after Q construct"
					return true
				}
			} else if policy.IsLocalLogin != nil && policy.IsLocalLogin(call) {
				r.ShouldDrop = true
				r.IsLoop = true
				r.DropReason = "Q path contains another local verified login"
				return true
			}
		}
		if policy.DisallowUnverified && r.Path[idx][2] == 'X' {
			r.ShouldDrop = true
			r.DropReason = "unverified Q path"
			return true
		}
	}

	// Check for server login in q construct (loop detection)
	if r.containsServerLogin(config.ServerLogin) {
		r.ShouldDrop = true
		r.IsLoop = true
		r.DropReason = "Loop detected - server login found in q construct"
		return true
	}

	// Check for duplicate callsign-SSID in q construct
	if r.hasDuplicateCallsigns() {
		r.ShouldDrop = true
		r.IsLoop = true
		r.DropReason = "Loop detected - duplicate callsign-SSID in q construct"
		return true
	}

	return false
}

// processDirectUDP processes direct UDP connection
func (r *QResult) processDirectUDP(config *QConfig) {
	if i := r.findQConstructIndex(); i >= 0 {
		r.Path = r.Path[:i]
	}
	if len(r.Path) == 0 || r.Path[len(r.Path)-1] != "TCPIP*" {
		r.Path = append(r.Path, "TCPIP*")
	}
	r.Path = append(r.Path, config.q('U'), config.ServerLogin)
}

// processUnverified processes unverified connection
func (r *QResult) processUnverified(config *QConfig, fromCall string) {
	if !strings.EqualFold(fromCall, config.ClientLogin) {
		// Packet not deemed "OK" from unverified connection - drop
		r.ShouldDrop = true
		r.DropReason = "FROMCALL doesn't match login in unverified connection"
		return
	}

	if idx := r.findQConstructIndex(); idx >= 0 && len(r.Path)-idx-1 > 1 {
		r.ShouldDrop = true
		r.DropReason = "multiple Q identifiers from unverified client"
		return
	}
	r.Path = []string{"TCPXX*", config.q('X'), config.ServerLogin}
}

// processVerifiedClientOnly processed verified connection
func (r *QResult) processVerifiedClientOnly(config *QConfig, fromCall string) {
	if strings.EqualFold(fromCall, config.ClientLogin) {
		// Should not happen for client-only connections
		return
	}

	if r.hasQConstruct() {
		qConstructIndex := r.findQConstructIndex()
		if qConstructIndex >= 0 && qConstructIndex+1 < len(r.Path) {
			qType := r.Path[qConstructIndex]

			// Preserve the received protocol ID; only change the entry type.
			switch qType[2] {
			case 'R', 'r':
				r.Path[qConstructIndex] = qType[:2] + "o"
			case 'S', 'C':
				r.Path[qConstructIndex] = qType[:2] + "O"
			}
		}
	} else if viaCall, ok := r.legacyI(); ok {
		r.Path = append(r.Path, config.q('o'), viaCall)
	} else {
		// Append qAO with login
		r.Path = append(r.Path, config.q('O'), config.ClientLogin)
	}
}

// An authenticated upload has no return path. Only a matching gate
// can claim RF reception. Other indirect packets retain their RF path
// and identify the submitting login without advertising messaging
func (r *QResult) processSendOnly(config *QConfig, fromCall string) {
	if !config.IsVerified || !aprsutils.ValidateLoginCallsign(config.ClientLogin) {
		r.ShouldDrop = true
		r.DropReason = "invalid send-only login"
		return
	}
	gated := false
	if i := r.findQConstructIndex(); i >= 0 {
		if len(r.Path) != i+2 {
			r.ShouldDrop = true
			r.DropReason = "ambiguous send-only path"
			return
		}
		kind := r.Path[i][2]
		gated = (kind == 'R' || kind == 'r' || kind == 'o') && strings.EqualFold(r.Path[i+1], config.ClientLogin)
		r.Path = r.Path[:i]
	} else if via, ok := r.legacyI(); ok {
		gated = strings.EqualFold(via, config.ClientLogin)
	} else if r.ShouldDrop {
		return
	}
	if strings.EqualFold(fromCall, config.ClientLogin) {
		r.Path = []string{"TCPIP*", config.q('O'), config.ServerLogin}
		return
	}
	kind := byte('O')
	if gated {
		kind = 'o'
	}
	r.Path = append(r.Path, config.q(kind), config.ClientLogin)
}

// processStandardConnection handles a bidirectional client
func (r *QResult) processStandardConnection(config *QConfig, fromCall string) {
	originated := strings.EqualFold(fromCall, config.ClientLogin)

	if r.hasQConstruct() {
		// Skip to "All packets with q constructs"
		return
	}

	if viaCall, ok := r.legacyI(); ok {
		typ := byte('r')
		if strings.EqualFold(viaCall, config.ClientLogin) {
			typ = 'R'
		}
		r.Path = append(r.Path, config.q(typ), viaCall)
		return
	}
	if r.ShouldDrop {
		return
	}

	if originated {
		r.Path = append(r.Path, config.q('C'), config.ServerLogin)
	} else {
		r.Path = append(r.Path, config.q('S'), config.ClientLogin)
	}
}

// processOutboundServer processed outbound connection
func (r *QResult) processOutboundServer(config *QConfig) {
	if r.hasQConstruct() {
		return
	}
	if viaCall, ok := r.legacyI(); ok {
		r.Path = append(r.Path, config.q('r'), viaCall)
		return
	}
	if r.ShouldDrop {
		return
	}
	ipHex := r.ipToHex(config.RemoteIP)
	if ipHex == "" {
		r.ShouldDrop = true
		r.DropReason = "missing upstream IP address"
		return
	}
	r.Path = append(r.Path, config.q('S'), ipHex)
}

// legacyI removes a terminal VIACALL,I pair. A bare I is malformed.
func (r *QResult) legacyI() (string, bool) {
	n := len(r.Path)
	if n == 0 || r.Path[n-1] != "I" {
		return "", false
	}
	if n < 2 || !aprsutils.ValidateQIdentifier(r.Path[n-2]) {
		r.ShouldDrop = true
		r.DropReason = "legacy I has no valid viacall"
		return "", false
	}
	via := r.Path[n-2]
	r.Path = r.Path[:n-2]
	return via, true
}

// applyFinalProcessing final processed qConstruct
func (r *QResult) applyFinalProcessing(config *QConfig) {
	if r.ShouldDrop {
		return
	}

	// Handle trace
	if config.EnableTrace || r.hasQType('I') {
		r.applyTrace(config)
	}
}

// applyTrace applied trace
func (r *QResult) applyTrace(config *QConfig) {
	if config.ConnectionType != ConnectionCorePeer && config.IsVerified && !r.containsLoginAfterQ(config.ClientLogin) {
		login := config.ClientLogin
		if login == "" && config.ConnectionType == ConnectionOutboundServer {
			login = r.ipToHex(config.RemoteIP)
		}
		if login == "" {
			r.ShouldDrop = true
			r.DropReason = "trace has no sender identity"
			return
		}
		r.Path = append(r.Path, login)
	}
	r.Path = append(r.Path, config.ServerLogin)
}

// hasQConstruct checks whether the path contained QConstruct
func (r *QResult) hasQConstruct() bool {
	for _, element := range r.Path {
		if strings.HasPrefix(element, "q") && len(element) == 3 {
			return true
		}
	}
	return false
}

// existingQConstruct returns the first q-construct token ("qXY") in the path,
// or "" if none is present.
func (r *QResult) existingQConstruct() string {
	for _, element := range r.Path {
		if strings.HasPrefix(element, "q") && len(element) == 3 {
			return element
		}
	}
	return ""
}

func (r *QResult) hasQType(typ byte) bool {
	q := r.existingQConstruct()
	return q != "" && q[2] == typ
}

// countQConstructs calculates the number of QConstruct included by path
func (r *QResult) countQConstructs() int {
	count := 0
	for _, element := range r.Path {
		if strings.HasPrefix(element, "q") && len(element) == 3 {
			count++
		}
	}
	return count
}

// findQConstructIndex finds index of first QConstruct
func (r *QResult) findQConstructIndex() int {
	for i, element := range r.Path {
		if strings.HasPrefix(element, "q") && len(element) == 3 {
			return i
		}
	}
	return -1
}

// replaceQConstruct replaces QConstruct
func (r *QResult) replaceQConstruct(newQType string, viaCall string) {
	index := r.findQConstructIndex()
	if index >= 0 {
		r.Path[index] = newQType
		if index+1 < len(r.Path) {
			r.Path[index+1] = viaCall
		} else {
			r.Path = append(r.Path, viaCall)
		}
	}
}

// hasTCPIPPath checks whether the path has TCPIP mark
func (r *QResult) hasTCPIPPath() bool {
	return slices.Contains(r.Path, "TCPIP*")
}

// containsServerLogin checks whether the path has server login mark
func (r *QResult) containsServerLogin(serverLogin string) bool {
	if r.findQConstructIndex() < 0 {
		return false
	}
	for _, element := range r.Path[r.findQConstructIndex()+1:] {
		if strings.EqualFold(element, serverLogin) {
			return true
		}
	}
	return false
}

// hasDuplicateCallsigns reports a duplicate callsign in the path. The
// comparison is CASE-SENSITIVE: "ASDF" and "asdf" are distinct.
func (r *QResult) hasDuplicateCallsigns() bool {
	idx := r.findQConstructIndex()
	if idx < 0 {
		return false
	}
	seen := make(map[string]bool)
	for _, call := range r.Path[idx+1:] {
		if seen[call] {
			return true
		}
		seen[call] = true
	}
	return false
}

// containsLoginAfterQ checks whether it has a login symbol after QConstruct
func (r *QResult) containsLoginAfterQ(login string) bool {
	idx := r.findQConstructIndex()
	if idx < 0 {
		return false
	}
	for _, call := range r.Path[idx+1:] {
		if strings.EqualFold(call, login) {
			return true
		}
	}
	return false
}

// ipToHex encodes all address bytes: 8 hex digits for IPv4, 32 for IPv6.
func (r *QResult) ipToHex(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%X", []byte(v4))
	}
	return fmt.Sprintf("%X", []byte(ip.To16()))
}

// GetPathString returns string of path result
func (r *QResult) GetPathString() string {
	return strings.Join(r.Path, ",")
}
