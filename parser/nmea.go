package parser

import (
	"strconv"
	"strings"
)

// parseNMEA decodes fields needed by position and symbol filters. Like aprsc,
// it accepts RMC status V and does not require a checksum for relay traffic.
func (p *Parsed) parseNMEA(body string) {
	p.Format, p.Body = "nmea", body
	if strings.HasPrefix(body, "ULT") {
		p.PacketType |= TypeWeather
		return
	}
	sentence, _, _ := strings.Cut(body, "*")
	fields := strings.Split(sentence, ",")
	latIndex := 0
	switch fields[0] {
	case "GPGGA":
		latIndex = 2
	case "GPGLL", "GPWPL":
		latIndex = 1
	case "GPRMC":
		if len(fields) < 3 || (fields[2] != "A" && fields[2] != "V") {
			return
		}
		latIndex = 3
	case "PNTS":
		if len(fields) < 3 || fields[1] != "1" || len(fields[2]) != 1 {
			return
		}
		latIndex = 7
	default:
		return
	}
	if len(fields) < latIndex+4 {
		return
	}
	lat, latOK := nmeaCoordinate(fields[latIndex], fields[latIndex+1], 2)
	lon, lonOK := nmeaCoordinate(fields[latIndex+2], fields[latIndex+3], 3)
	if !latOK || !lonOK {
		return
	}
	p.Lat, p.Lon, p.HasPosition = lat, lon, true
	p.PacketType |= TypePosition
	p.Symbol = nmeaSymbol(p.To)
	if fields[0] == "GPRMC" {
		p.GPSFixStatus = fields[2] == "A"
	}
}

func nmeaCoordinate(value, hemisphere string, degrees int) (float64, bool) {
	if len(value) < degrees+2 || len(hemisphere) != 1 {
		return 0, false
	}
	for i, c := range value {
		if c >= '0' && c <= '9' || (c == '.' && i == degrees+2 && i < len(value)-1) {
			continue
		}
		return 0, false
	}
	deg, err := strconv.Atoi(value[:degrees])
	minutes, minErr := strconv.ParseFloat(value[degrees:], 64)
	if err != nil || minErr != nil || minutes >= 60 {
		return 0, false
	}
	coordinate := float64(deg) + minutes/60
	hemisphere = strings.ToUpper(hemisphere)
	if degrees == 2 {
		if coordinate > 90 || (hemisphere != "N" && hemisphere != "S") {
			return 0, false
		}
	} else if coordinate > 180 || (hemisphere != "E" && hemisphere != "W") {
		return 0, false
	}
	if hemisphere == "S" || hemisphere == "W" {
		coordinate = -coordinate
	}
	return coordinate, true
}

// nmeaSymbol decodes GPS/SPC/SYM destination symbols (APRS101 chapter 20).
func nmeaSymbol(destination string) []string {
	destination, _, _ = strings.Cut(destination, "-")
	if len(destination) < 5 || (destination[:3] != "GPS" && destination[:3] != "SPC" && destination[:3] != "SYM") {
		return nil
	}
	code := destination[3:]
	if len(code) > 3 {
		code = code[:3]
	}
	if len(code) == 3 && (code[0] == 'C' || code[0] == 'E') {
		n, err := strconv.Atoi(code[1:])
		if err != nil || code[1] < '0' || code[1] > '9' || n < 1 || n > 94 {
			return nil
		}
		table := "/"
		if code[0] == 'E' {
			table = "\\"
		}
		return []string{string(rune(n + 32)), table}
	}
	// Each row maps a destination prefix and character interval to a table.
	for _, row := range []struct{ primary, alternate, first, last, symbol byte }{
		{'B', 'O', 'B', 'P', '!'}, {'P', 'A', '0', '9', '0'},
		{'P', 'A', 'A', 'Z', 'A'}, {'M', 'N', 'R', 'X', ':'},
		{'H', 'D', 'S', 'X', '['}, {'L', 'S', 'A', 'Z', 'a'},
		{'J', 'Q', '1', '4', '{'},
	} {
		if (code[0] != row.primary && code[0] != row.alternate) || code[1] < row.first || code[1] > row.last {
			continue
		}
		table := byte('/')
		if code[0] == row.alternate {
			table = '\\'
		}
		if len(code) == 3 {
			if table != '\\' || !(code[2] >= '0' && code[2] <= '9' || code[2] >= 'A' && code[2] <= 'Z') {
				return nil
			}
			table = code[2]
		}
		return []string{string(row.symbol + code[1] - row.first), string(table)}
	}
	return nil
}
