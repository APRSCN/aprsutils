package parser

import (
	"errors"
	"fmt"
	"strings"
)

// ErrThirdParty marks an invalid recognised envelope, including excessive
// nesting. Relays must reject it even when they allow undecodable payloads.
var ErrThirdParty = errors.New("invalid third-party envelope")

// parseThirdParty parses third-party data from APRS packet
func (p *Parsed) parseThirdParty(body string, conf *config, depth int) error {
	head, _, found := strings.Cut(body, ":")
	sourceEnd := strings.IndexByte(head, '>')
	if !found || sourceEnd < 0 || sourceEnd > 9 {
		p.parseInvalid(body)
		return nil
	}
	if depth >= MaxThirdPartyDepth {
		return fmt.Errorf("%w: nesting limit exceeded", ErrThirdParty)
	}

	parsed, err := parse(body, conf, depth+1)
	if parsed.To == "" {
		return fmt.Errorf("%w: %v", ErrThirdParty, err)
	}

	// Keep wire identity on the envelope; filters inspect the decoded payload.
	raw, from, to, path := p.Raw, p.From, p.To, p.Path
	*p = parsed
	p.Raw, p.From, p.To, p.Path = raw, from, to, path
	p.Format = "thirdparty"
	p.PacketType |= TypeThirdParty
	p.SubPacket = &parsed

	return err
}
