package parser

import (
	"errors"
	"math"
	"strconv"
	"strings"

	"go.gh.ink/regexp"

	"github.com/APRSCN/aprsutils"
	"github.com/APRSCN/aprsutils/utils"
)

// parsePosition parses position format APRS packet
func (p *Parsed) parsePosition(packetType string, body string) error {
	// Check format
	if !strings.Contains("!=/@;", packetType) {
		packetType = "!"
		_, body, _ = utils.SplitOnce(body, "!")
	}

	// Attempt to parse object report format
	if packetType == ";" {
		matches := regexp.MustCompile(`^([ -~]{9})(\*|_)`).FindStringSubmatch(body)
		if len(matches) >= 3 {
			name := matches[1]
			flag := matches[2]

			// Object names are fixed-width (9 chars) space-padded; trim so
			// filters (o/NAME) and consumers see the logical name.
			p.ObjectName = strings.TrimRight(name, " ")
			p.Alive = flag == "*"

			body = string([]rune(body)[10:])
		} else {
			return errors.New("invalid format")
		}
	} else {
		p.MessageCapable = strings.Contains("@=", packetType)
	}

	// Decode timestamp
	if strings.Contains("/@;", packetType) {
		var err error
		body, err = p.parseTimeStamp(packetType, body)
		if err != nil {
			return err
		}
	}
	if utils.StringLen(body) == 0 && p.Timestamp != 0 {
		return errors.New("invalid timestamp format")
	}

	// Decode body
	var err error
	if regexp.MustCompile(`^[0-9\s]{4}\.[0-9\s]{2}[NS].[0-9\s]{5}\.[0-9\s]{2}[EW]`).MatchString(body) {
		body, err = p.parseNormal(body)
		if err != nil {
			return err
		}
	}
	if len(p.Symbol) < 2 {
		body, err = p.parseCompressed(body)
		if err != nil {
			return err
		}
	}

	// Check symbol
	if len(p.Symbol) < 2 {
		return errors.New("invalid symbol format")
	}

	// Check for weather info
	if p.Symbol[0] == "_" {
		// Attempt to parse winddir/speed
		// Page 92 of the spec
		body = p.parseDataExtensions(body)
		p.parseWeatherData(body)
	} else {
		p.parseComment(body)
	}

	// Object
	if packetType == ";" {
		p.ObjectFormat = p.Format
		p.Format = "object"
	}

	return nil
}

// parseCompressed parses compressed APRS packet
func (p *Parsed) parseCompressed(body string) (string, error) {
	// Attempt to parse as compressed position report
	// Check length
	if utils.StringLen(body) < 13 {
		return body, errors.New("invalid compressed format")
	}

	compressed := []rune(body)[:13]

	// The first byte is the symbol table id. A genuine compressed report begins
	// with '/', '\\', a digit (0-9) or a letter (A-Z, a-j) overlay. Bailing out
	// here keeps non-position payloads (status, messages, free text) from being
	// force-decoded into bogus coordinates.
	symTable := compressed[0]
	if !(symTable == '/' || symTable == '\\' ||
		(symTable >= '0' && symTable <= '9') ||
		(symTable >= 'A' && symTable <= 'Z') ||
		(symTable >= 'a' && symTable <= 'j')) {
		return body, errors.New("invalid compressed symbol table")
	}

	// The 4-byte lat/lon groups must be printable base-91 digits in '!'..'{'.
	for i := 1; i <= 8; i++ {
		if compressed[i] < '!' || compressed[i] > '{' {
			return body, errors.New("invalid compressed coordinates")
		}
	}

	// Set format
	p.Format = "compressed"

	body = string([]rune(body)[13:])

	symbolTable := string(compressed[0])
	symbol := string(compressed[9])

	base91Lat, err := aprsutils.ToDecimal(string(compressed[1:5]))
	if err != nil {
		return body, err
	}
	base91Lon, err := aprsutils.ToDecimal(string(compressed[5:9]))
	if err != nil {
		return body, err
	}

	latitude := 90 - (float64(base91Lat) / 380926)
	longitude := -180 + (float64(base91Lon) / 190463)

	// The course/speed/altitude bytes are raw printable ASCII offset by 33.
	// (The previous implementation used strconv.Atoi on a single character,
	// which silently yielded 0 for any non-digit byte and corrupted decoding.)
	c1 := int(compressed[10]) - 33
	s1 := int(compressed[11]) - 33
	ctype := int(compressed[12]) - 33

	if c1 == -1 {
		if ctype&0x20 == 0x20 {
			p.GPSFixStatus = true
		} else {
			p.GPSFixStatus = false
		}
	}

	if c1 == -1 || s1 == -1 {
		// Do nothing
	} else if ctype&0x18 == 0x10 {
		p.Altitude = math.Pow(1.002, float64(c1*91+s1)) * 0.3048
	} else if c1 >= 0 && c1 <= 89 {
		course := 360
		if c1 != 0 {
			course = c1 * 4
		}
		speed := (math.Pow(1.08, float64(s1)) - 1) * 1.852 // From knts To kph

		p.Course = float64(course)
		p.Speed = speed
	} else if c1 == 90 {
		p.RadioRange = (2 * math.Pow(1.08, float64(s1))) * 1.609344
	}

	p.Symbol = []string{symbol, symbolTable}
	p.Lon = longitude
	p.Lat = latitude

	return body, nil
}

// parseNormal parses normal APRS packet
func (p *Parsed) parseNormal(body string) (string, error) {
	pattern := `^(\d{2})([0-9 ]{2}\.[0-9 ]{2})([NnSs])([\/\\0-9A-Z])` +
		`(\d{3})([0-9 ]{2}\.[0-9 ]{2})([EeWw])([\x21-\x7e])(.*)$`

	re := regexp.MustCompile(pattern)
	matches := re.FindStringSubmatch(body)

	if len(matches) < 10 {
		return body, nil
	}

	p.Format = "uncompressed"

	latDeg := matches[1]
	latMin := matches[2]
	latDir := matches[3]
	symbolTable := matches[4]
	lonDeg := matches[5]
	lonMin := matches[6]
	lonDir := matches[7]
	symbol := matches[8]
	remainingBody := matches[9]

	posAmbiguity := strings.Count(latMin, " ")
	if posAmbiguity != strings.Count(lonMin, " ") {
		return body, errors.New("latitude and longitude ambiguity mismatch")
	}
	p.PosAmbiguity = posAmbiguity

	if posAmbiguity >= 4 {
		latMin = "30"
		lonMin = "30"
	} else {
		latMin = strings.Replace(latMin, " ", "5", 1)
		lonMin = strings.Replace(lonMin, " ", "5", 1)
	}

	latDegInt, err := strconv.Atoi(latDeg)
	if err != nil {
		return body, errors.New("invalid latitude degrees")
	}
	if latDegInt > 89 || latDegInt < 0 {
		return body, errors.New("latitude is out of range (0-90 degrees)")
	}

	lonDegInt, err := strconv.Atoi(lonDeg)
	if err != nil {
		return body, errors.New("invalid longitude degrees")
	}
	if lonDegInt > 179 || lonDegInt < 0 {
		return body, errors.New("longitude is out of range (0-180 degrees)")
	}

	// From DDMM.MM to decimal
	latMinFloat, err := strconv.ParseFloat(strings.TrimSpace(latMin), 64)
	if err != nil || latMinFloat < 0 || latMinFloat >= 60 {
		return body, errors.New("invalid latitude minutes")
	}
	latitude := float64(latDegInt) + (latMinFloat / 60.0)

	lonMinFloat, err := strconv.ParseFloat(strings.TrimSpace(lonMin), 64)
	if err != nil || lonMinFloat < 0 || lonMinFloat >= 60 {
		return body, errors.New("invalid longitude minutes")
	}
	longitude := float64(lonDegInt) + (lonMinFloat / 60.0)

	if strings.Contains("Ss", string([]rune(latDir)[0])) {
		latitude *= -1
	}
	if strings.Contains("Ww", string([]rune(lonDir)[0])) {
		longitude *= -1
	}

	// Save result
	p.Symbol = []string{symbol, symbolTable}
	p.Lon = longitude
	p.Lat = latitude

	return remainingBody, nil
}
