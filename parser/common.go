package parser

import (
	"errors"
	"strings"

	"go.gh.ink/regexp"

	"github.com/APRSCN/aprsutils"
	"github.com/APRSCN/aprsutils/utils"
)

// parseHeader parses header of APRS packet
func (p *Parsed) parseHeader(head string, conf *config) error {
	// Split fromCall and path
	fromCall, path, ok := utils.SplitOnce(head, ">")
	if !ok {
		return errors.New("invalid packet header")
	}

	// Check fromCall
	if !aprsutils.ValidateCallsign(fromCall) {
		return errors.New("fromCallsign is invalid")
	}

	// Split paths
	paths := strings.Split(path, ",")
	if len(paths) < 1 {
		return errors.New("no toCallsign in header")
	}

	// Check toCall
	if utils.StringLen(paths[0]) == 0 {
		return errors.New("no toCallsign in header")
	}

	toCall := paths[0]
	paths = paths[1:]

	// Validate callsign
	if !conf.disableToCallsignValidate {
		if ok = aprsutils.ValidateCallsign(toCall); !ok {
			return errors.New("invalid toCallsign in header")
		}
	}

	afterQ := false
	for _, pa := range paths {
		if len(pa) == 3 && pa[0] == 'q' {
			afterQ = true
			continue
		}
		if afterQ {
			if !aprsutils.ValidateQIdentifier(pa) {
				return errors.New("invalid identifier after Q construct")
			}
		} else if !aprsutils.ValidatePathCallsign(strings.TrimSuffix(pa, "*")) {
			return errors.New("invalid callsign in path")
		}
	}

	// Save result
	p.From = fromCall
	p.To = toCall
	p.Path = paths

	return nil
}

// parseBody parses body of APRS packet
func (p *Parsed) parseBody(body string, conf *config, depth int) error {
	// Get type (first rune)
	runes := []rune(body)
	if len(runes) == 0 {
		return errors.New("packet body is empty")
	}
	packetType := string(runes[0:1])
	body = string(runes[1:])

	// Only status reports may have an empty payload (e.g. ">").
	if utils.StringLen(body) == 0 && packetType != ">" {
		return errors.New("packet body is empty after packet type character")
	}

	// Reject formats we explicitly do not decode.
	if _, ok := unsupportedFormats[packetType]; ok {
		p.parseInvalid(body)
		return errors.New("packet type is unsupported")
	}

	// Match type
	switch packetType {
	// 3rd party traffic
	case "}":
		if err := p.parseThirdParty(body, conf, depth); err != nil {
			return err
		}
	// Invalid
	case ",":
		p.parseInvalid(body)
	// User defined
	case "{":
		p.parseUserDefined(body)
		p.PacketType |= TypeUserDef
	// Status report
	case ">":
		p.parseStatus(body)
		p.PacketType |= TypeStatus
	// Query
	case "?":
		p.parseQuery(body)
		p.PacketType |= TypeQuery
	// Telemetry report (Tnnn or T#nnn)
	case "T":
		p.parseTelemetryReport(body)
		p.PacketType |= TypeTelemetry
	// Raw NMEA / GPS sentence
	case "$":
		p.parseNMEA(body)
		p.PacketType |= TypeNMEA
	// Item report
	case ")":
		if err := p.parseItem(body); err != nil {
			return err
		}
		p.PacketType |= TypeItem
	// Mic-E packet
	case "`", "‘", "'":
		if _, err := p.parseMicE(p.To, body); err != nil {
			return err
		}
		p.PacketType |= TypePosition
	// Message packet
	case ":":
		p.parseMessage(body)
		p.PacketType |= TypeMessage
		if p.Format == "bulletin" || p.Format == "group-bulletin" || p.Format == "announcement" {
			p.PacketType |= TypeBulletin
		}
	// Positionless weather report ("_" classic, "#"/"*" raw)
	case "_", "#", "*":
		if _, err := p.parseWeather(body); err != nil {
			return err
		}
		p.PacketType |= TypeWeather
	// Object report
	case ";":
		if err := p.parsePosition(packetType, body); err != nil {
			return err
		}
		p.PacketType |= TypeObject
	// Position report (regular or compressed)
	case "!", "=", "/", "@":
		if err := p.parsePosition(packetType, body); err != nil {
			return err
		}
		p.PacketType |= TypePosition
	default:
		// Some clients omit the leading data-type char; if an embedded '!'
		// appears early, treat the body as a position report.
		if pos := strings.Index(body, "!"); pos >= 0 && pos < 40 {
			if err := p.parsePosition(packetType, body); err != nil {
				return err
			}
			p.PacketType |= TypePosition
		} else {
			p.parseInvalid(body)
		}
	}

	// Mark presence of a usable position fix for position-aware filters. A
	// symbol pair is necessary but not sufficient: require the decoded
	// coordinates to be within the physically valid range so that mis-decoded
	// non-position payloads cannot leak in as bogus far-away fixes.
	if len(p.Symbol) == 2 && p.Lat >= -90 && p.Lat <= 90 && p.Lon >= -180 && p.Lon <= 180 {
		p.HasPosition = true
	}

	// Weather data also implies a weather type even on positioned reports.
	if len(p.Weather) > 0 {
		p.PacketType |= TypeWeather
	}

	// NWS detection: messages/objects whose addressee/identifier/source look
	// like National Weather Service broadcasts.
	if p.PacketType.Has(TypeMessage|TypeObject) && isNWS(p) {
		p.PacketType |= TypeNWS
	}

	return nil
}

// Match aprsc's source-based t/c classification, including bare CW/DW/EW.
var cwopCallRE = regexp.MustCompile(`^[CDE]W[0-9]*$`)

// isNWS heuristically detects National Weather Service broadcasts.
func isNWS(p *Parsed) bool {
	if strings.HasPrefix(p.Addressee, "NWS") || strings.HasPrefix(p.Identifier, "NWS") {
		return true
	}
	if strings.HasPrefix(p.From, "NWS") {
		return true
	}
	return false
}
